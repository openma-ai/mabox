//! Comprehensive unit, concurrency, state-machine, and HTTP end-to-end test
//! suite for RFC-0003 Phase 2–3:
//! - Pure-Rust SHA-1 (FIPS-180-4) + Git Packfile v2 + `OFS_DELTA` / `REF_DELTA`
//! - Continuity + Pando immutable Pack/WAL + Evictable CHBL `NVMe` hot cache
//! - 50-way concurrent Per-Ref CAS push contention (0 lost updates, 0 locks)
//! - Real Smart HTTP `info/refs`, `git-receive-pack`, `git-upload-pack`
//! - Virtual `refs/live/<branch>` 0-VM-boot synthesis & fail-closed security gates
//! - Pure Sans-I/O Speculative `CoW` Merge Queue FSM & `/v1/changes/{id}/merge`
//! - `ExecutableTrajectory` RLVR/DPO/SFT exporter & `/v1/datasets/export`

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use mabox_git::{
    AttestationPublicKey, CasBlobStore, ChangeRecord, ChangeStatus, ChblPackCache,
    CheckpointResponse, CommitStatusPayload, ConflictState, CreateSandboxRequest,
    CreateTemplateRequest, DatasetExportError, DatasetExportRequest, DatasetFormat,
    DormantEntryKind, DormantFileEntry, ExecCommandRequest, ExecCommandResponse,
    ExecutableTrajectory, ExecutionAttestation, ForgeChangeNode, ForgeCompanion,
    ForgeMergeQueueFsm, GitHubApiClient, GitHubCommentReceipt, GitHubError, GitHubIssue,
    GitHubMirror, GitHubPullRequest, GitHubRepoInfo, GitObject, GitObjectKind, HumanFeedback,
    InMemoryCasStore, InMemoryObjectCasStore, LiveRefError, LiveSynthesisLimits, MaboxApiError,
    MaboxPublicApiClient, MergeQueueError, MirrorSyncMode, ObjectCasStore, PackStore,
    PackStoreError, PktLine, PromoteSandboxRequest, PromoteSandboxResponse, RegisterMirrorRequest,
    RunIssueRequest, SandboxResponse, ServiceResponse, SpeculationPhase, SqliteForgeStore,
    TemplateResponse, ToolIoEvent, TrajectoryAttemptNode, TrajectoryEnv, TrajectoryRecord,
    TrajectoryTurn, TreeEntry, UpsertServiceRequest, VerificationFreshness, ZERO_OID,
    apply_git_delta, build_commit_object, build_packfile_v2, build_tree_object, encode_pkt_line,
    export_datasets, parse_packfile_v2, parse_pkt_lines, push_flush_pkt, server, sha1_digest,
    sha1_hex, synthesize_live_ref,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::JoinSet;

// ============================================================================
// Mock `MaboxPublicApiClient` (with Dormant 0-VM-boot FS support) & GitHub mock
// ============================================================================

#[derive(Default)]
struct Phase2MockMaboxState {
    dormant_entries: BTreeMap<String, Vec<DormantFileEntry>>,
    dormant_files: BTreeMap<(String, String), Vec<u8>>,
    exec_count: usize,
    sandbox_creates: Vec<CreateSandboxRequest>,
    fail_verify_substring: Option<String>,
}

struct Phase2MockMabox {
    state: Mutex<Phase2MockMaboxState>,
}

impl Phase2MockMabox {
    fn new() -> Self {
        Self {
            state: Mutex::new(Phase2MockMaboxState::default()),
        }
    }

    fn set_dormant_workspace(
        &self,
        sandbox_id: &str,
        entries: Vec<DormantFileEntry>,
        files: BTreeMap<String, Vec<u8>>,
    ) {
        let mut g = self.state.lock().expect("lock");
        g.dormant_entries.insert(sandbox_id.to_owned(), entries);
        for (path, bytes) in files {
            g.dormant_files.insert((sandbox_id.to_owned(), path), bytes);
        }
    }

    fn exec_count(&self) -> usize {
        self.state.lock().expect("lock").exec_count
    }
}

impl MaboxPublicApiClient for Phase2MockMabox {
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
            self.state
                .lock()
                .expect("lock")
                .sandbox_creates
                .push(req.clone());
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
            let mut g = self.state.lock().expect("lock");
            g.exec_count += 1;
            let fail = g.fail_verify_substring.as_deref().is_some_and(|needle| {
                req.sandbox_id.contains(needle)
                    || req.command.iter().any(|arg| arg.contains(needle))
            });
            let exit_code = i32::from(fail);
            Ok(ExecCommandResponse {
                exit_code,
                stdout: if fail {
                    "verification failed".to_owned()
                } else {
                    "ok".to_owned()
                },
                stderr: String::new(),
                attestation: Some(ExecutionAttestation {
                    attestation_id: format!("att-{}", req.sandbox_id),
                    key_id: "node-k1".to_owned(),
                    algorithm: "ed25519".to_owned(),
                    template_digest: "sha256:1111".to_owned(),
                    harness_digest: Some("sha256:2222".to_owned()),
                    input_checkpoint: None,
                    output_checkpoint: Some(format!("cp-{}", req.sandbox_id)),
                    egress_hosts: Vec::new(),
                    exit_code,
                    signature_hex: "abcdef0123456789".to_owned(),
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
                cas_digest: Some("cas://cp/ok".to_owned()),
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
                url: "https://preview.mabox.local".to_owned(),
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

    fn list_dormant_upper(
        &self,
        sandbox_id: &str,
        _prefix: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<DormantFileEntry>, MaboxApiError>> {
        let sb = sandbox_id.to_owned();
        Box::pin(async move {
            let g = self.state.lock().expect("lock");
            Ok(g.dormant_entries.get(&sb).cloned().unwrap_or_default())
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
            let g = self.state.lock().expect("lock");
            let stripped = p.trim_start_matches("/workspace/").to_owned();
            g.dormant_files
                .get(&(sb.clone(), p.clone()))
                .or_else(|| g.dormant_files.get(&(sb, stripped)))
                .cloned()
                .ok_or_else(|| MaboxApiError::new(Some(404), format!("not found: {p}")))
        })
    }
}

struct MinimalGitHubMock {
    head_sha: String,
    files: BTreeMap<String, String>,
}

impl MinimalGitHubMock {
    fn new(head_sha: &str) -> Self {
        let mut files = BTreeMap::new();
        files.insert(
            "Cargo.toml".to_owned(),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n".to_owned(),
        );
        files.insert("Cargo.lock".to_owned(), "version = 4\n".to_owned());
        Self {
            head_sha: head_sha.to_owned(),
            files,
        }
    }
}

impl GitHubApiClient for MinimalGitHubMock {
    fn fetch_repo_info(
        &self,
        owner: &str,
        repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubRepoInfo, GitHubError>> {
        let o = owner.to_owned();
        let r = repo.to_owned();
        let sha = self.head_sha.clone();
        Box::pin(async move {
            Ok(GitHubRepoInfo {
                owner: o,
                repo: r,
                default_branch: "main".to_owned(),
                head_sha: sha,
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
        let mut out = BTreeMap::new();
        for p in paths {
            if let Some(content) = self.files.get(p) {
                out.insert(p.clone(), content.clone());
            }
        }
        Box::pin(async move { Ok(out) })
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
                title: format!("Issue #{issue_number}"),
                body: "Fix the bug".to_owned(),
                author: "alice".to_owned(),
            })
        })
    }

    fn list_open_pull_requests(
        &self,
        _owner: &str,
        _repo: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<Vec<GitHubPullRequest>, GitHubError>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn post_pr_comment(
        &self,
        _owner: &str,
        _repo: &str,
        _pr_number: u64,
        _body: &str,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<GitHubCommentReceipt, GitHubError>> {
        Box::pin(async {
            Ok(GitHubCommentReceipt {
                comment_id: 1,
                url: "https://github.com/acme/shop/pull/1#issuecomment-1".to_owned(),
            })
        })
    }

    fn set_commit_status(
        &self,
        _owner: &str,
        _repo: &str,
        _commit_sha: &str,
        _payload: CommitStatusPayload,
    ) -> mabox_git::mabox_api::BoxFuture<'_, Result<(), GitHubError>> {
        Box::pin(async { Ok(()) })
    }
}

fn make_commit_bundle(
    filename: &str,
    content: &[u8],
    parent: Option<&str>,
    msg: &str,
) -> (String, Vec<GitObject>) {
    let blob = GitObject::blob(content.to_vec());
    let tree = build_tree_object(&[TreeEntry {
        mode: "100644".to_owned(),
        name: filename.to_owned(),
        oid: blob.oid(),
    }]);
    let parents: Vec<String> = parent.map_or_default(|p| vec![p.to_owned()]);
    let commit = build_commit_object(
        &tree.oid_hex(),
        &parents,
        "Dev <dev@acme.dev> 1700000000 +0000",
        "Dev <dev@acme.dev> 1700000000 +0000",
        msg,
    );
    let commit_oid = commit.oid_hex();
    (commit_oid, vec![blob, tree, commit])
}

fn build_receive_pack_body(
    old_oid: &str,
    new_oid: &str,
    ref_name: &str,
    objects: &[GitObject],
) -> Vec<u8> {
    let mut body = Vec::new();
    let cmd = format!("{old_oid} {new_oid} {ref_name}\0report-status atomic\n");
    body.extend_from_slice(&encode_pkt_line(cmd.as_bytes()).expect("pkt"));
    push_flush_pkt(&mut body);
    if !objects.is_empty() {
        body.extend_from_slice(&build_packfile_v2(objects).expect("pack"));
    }
    body
}

// ============================================================================
// 1. Pure-Rust SHA-1 (FIPS-180-4) & Packfile v2 + OFS_DELTA / REF_DELTA
// ============================================================================

#[test]
fn sha1_fips_180_4_vectors_and_packfile_v2_roundtrip_including_deltas() {
    assert_eq!(sha1_hex(b""), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(sha1_hex(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(
        sha1_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    let million_a = vec![b'a'; 1_000_000];
    assert_eq!(
        sha1_hex(&million_a),
        "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
    );

    // Git blob OID canonical test: `git hash-object` for "hello world\n"
    let hello_blob = GitObject::blob(b"hello world\n".to_vec());
    assert_eq!(
        hello_blob.oid_hex(),
        "3b18e512dba79e4c8300dd08aeb37f8e728b8dad"
    );

    // Packfile v2 roundtrip
    let (_commit_oid, objs) = make_commit_bundle("README.md", b"hello mabox\n", None, "init");
    let pack = build_packfile_v2(&objs).expect("pack build");
    let parsed = parse_packfile_v2(&pack, |_| None).expect("pack parse");
    assert_eq!(parsed, objs);

    // Corrupt trailing SHA-1 checksum must fail closed
    let mut corrupt = pack.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 0xFF;
    assert!(parse_packfile_v2(&corrupt, |_| None).is_err());

    // Delta instruction application: base "hello world\n" -> target "hello mabox!\n"
    let base = b"hello world\n";
    // delta header: base_size=12, target_size=13; copy offset=0 len=6 ("hello "), insert 7 ("mabox!\n")
    let mut delta = vec![12_u8, 13_u8];
    delta.push(0x80 | 0x10); // copy: offset=0 (implicit), size byte 0 present
    delta.push(6); // len = 6
    delta.push(7); // insert 7 bytes
    delta.extend_from_slice(b"mabox!\n");
    let target = apply_git_delta(base, &delta).expect("delta apply");
    assert_eq!(target, b"hello mabox!\n");

    // Packfile containing REF_DELTA resolving against external base object!
    let mut ref_delta_pack = Vec::new();
    ref_delta_pack.extend_from_slice(b"PACK");
    ref_delta_pack.extend_from_slice(&2_u32.to_be_bytes());
    ref_delta_pack.extend_from_slice(&1_u32.to_be_bytes());
    // Type 7 (REF_DELTA), uncompressed delta len = delta.len()
    let dlen = delta.len();
    let low4 = u8::try_from(dlen & 0x0F).expect("4-bit");
    let first = (7_u8 << 4) | low4 | if dlen >= 16 { 0x80 } else { 0 };
    ref_delta_pack.push(first);
    let mut rem = dlen >> 4;
    while rem > 0 {
        let mut b = u8::try_from(rem & 0x7F).expect("7-bit");
        rem >>= 7;
        if rem > 0 {
            b |= 0x80;
        }
        ref_delta_pack.push(b);
    }
    ref_delta_pack.extend_from_slice(&hello_blob.oid());
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&delta).expect("zlib write");
    ref_delta_pack.extend_from_slice(&enc.finish().expect("zlib finish"));
    let csum = sha1_digest(&ref_delta_pack);
    ref_delta_pack.extend_from_slice(&csum);

    let resolved = parse_packfile_v2(&ref_delta_pack, |oid| {
        (*oid == hello_blob.oid()).then(|| hello_blob.clone())
    })
    .expect("REF_DELTA pack parses cleanly");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].kind, GitObjectKind::Blob);
    assert_eq!(resolved[0].data, b"hello mabox!\n");
}

// ============================================================================
// 2. Continuity + Pando Immutable Pack/WAL + Evictable CHBL NVMe Hot Cache
// ============================================================================

#[tokio::test]
async fn chbl_hot_cache_keeps_cold_repos_zero_bytes_evicts_lru_and_hydrates_on_miss() {
    let tmp_dir = std::env::temp_dir().join(format!("mabox-git-chbl-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp_dir);

    let remote_cas = Arc::new(InMemoryObjectCasStore::new());
    let (_, objs_a) = make_commit_bundle("a.txt", &vec![b'A'; 400], None, "commit A");
    let (_, objs_b) = make_commit_bundle("b.txt", &vec![b'B'; 400], None, "commit B");
    let pack_a = build_packfile_v2(&objs_a).expect("pack a");
    let pack_b = build_packfile_v2(&objs_b).expect("pack b");

    // Set cache budget large enough for ONE pack, smaller than TWO packs -> forces LRU eviction!
    let max_bytes = u64::try_from(pack_a.len().max(pack_b.len()) + 32).expect("u64");
    let hot_cache = Arc::new(ChblPackCache::on_disk(&tmp_dir, max_bytes).expect("disk cache"));
    let pack_store = PackStore::new(remote_cas.clone(), hot_cache.clone());

    // Push cold repo packs (`warm_hot_cache = false`): 0 B local cache footprint!
    let meta_a = pack_store.put_pack(&pack_a, false).await.expect("put a");
    let meta_b = pack_store.put_pack(&pack_b, false).await.expect("put b");
    assert!(meta_a.pack_cas_ref.starts_with("git/packs/"));
    assert!(
        std::path::Path::new(&meta_a.pack_cas_ref)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("pack"))
    );
    assert_eq!(pack_store.cache_stats().used_bytes, 0);
    assert_eq!(pack_store.cache_stats().cached_entries, 0);

    // First read of A: miss -> hydrates from CAS (`remote_gets == 1`)
    let fetched_a1 = pack_store
        .get_pack(&meta_a.pack_cas_ref)
        .await
        .expect("get a1");
    assert_eq!(fetched_a1, pack_a);
    assert_eq!(remote_cas.remote_get_count(), 1);
    assert_eq!(pack_store.cache_stats().cached_entries, 1);

    // Second read of A: cache HIT (`remote_gets` stays 1!)
    let fetched_a2 = pack_store
        .get_pack(&meta_a.pack_cas_ref)
        .await
        .expect("get a2");
    assert_eq!(fetched_a2, pack_a);
    assert_eq!(remote_cas.remote_get_count(), 1);
    assert_eq!(pack_store.cache_stats().hits, 1);

    // Reading B triggers miss hydration AND evicts A from bounded disk cache!
    let fetched_b = pack_store
        .get_pack(&meta_b.pack_cas_ref)
        .await
        .expect("get b");
    assert_eq!(fetched_b, pack_b);
    assert_eq!(remote_cas.remote_get_count(), 2);
    let stats = pack_store.cache_stats();
    assert!(stats.used_bytes <= max_bytes);
    assert_eq!(stats.evictions, 1);
    assert!(!hot_cache.contains(&meta_a.pack_cas_ref));
    assert!(hot_cache.contains(&meta_b.pack_cas_ref));

    // Re-reading evicted A automatically re-hydrates from immutable CAS!
    let fetched_a3 = pack_store
        .get_pack(&meta_a.pack_cas_ref)
        .await
        .expect("get a3");
    assert_eq!(fetched_a3, pack_a);
    assert_eq!(remote_cas.remote_get_count(), 3);

    // Corrupt object in CAS must fail closed with IntegrityMismatch
    let corrupt_key = format!("git/packs/{}.pack", "f".repeat(64));
    remote_cas
        .put_object(&corrupt_key, b"corrupted pack bytes".to_vec())
        .await
        .expect("insert corrupt");
    let err = pack_store
        .get_pack(&corrupt_key)
        .await
        .expect_err("corrupt pack must fail SHA-256 check");
    assert!(matches!(err, PackStoreError::IntegrityMismatch { .. }));

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

// ============================================================================
// 3. 50-Way Concurrent Per-Ref CAS Push Contention Test
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn concurrent_50_way_per_ref_cas_push_has_zero_lost_updates_and_exact_cas_conflicts() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let cas = Arc::new(InMemoryCasStore::new());
    let mabox = Arc::new(Phase2MockMabox::new());
    let github = Arc::new(MinimalGitHubMock::new(ZERO_OID));
    let pack_cas = Arc::new(InMemoryObjectCasStore::new());
    let pack_store = Arc::new(PackStore::new(
        pack_cas.clone(),
        Arc::new(ChblPackCache::in_memory(16 * 1024 * 1024)),
    ));
    let companion = Arc::new(
        ForgeCompanion::new(
            store.clone(),
            mabox,
            github,
            cas,
            "preview.mabox.local",
            None,
        )
        .with_pack_store(pack_store),
    );

    // Seed initial `refs/heads/main` commit.
    let (init_oid, init_objs) = make_commit_bundle("init.txt", b"v0\n", None, "initial");
    let init_body = build_receive_pack_body(ZERO_OID, &init_oid, "refs/heads/main", &init_objs);
    let init_res = companion
        .git_receive_pack("acme", "concurrent", &init_body)
        .await
        .expect("init push");
    assert!(init_res.committed);

    // Scenario A: 50 concurrent writers race to update the EXACT SAME ref (`refs/heads/main`)
    // using the same stale `expected_oid = init_oid`.
    // Invariant: EXACTLY 1 commits, EXACTLY 49 get clean CAS mismatch rejection!
    let mut same_ref_set = JoinSet::new();
    for worker in 0..50_usize {
        let comp = Arc::clone(&companion);
        let parent_oid = init_oid.clone();
        same_ref_set.spawn(async move {
            let (oid, objs) = make_commit_bundle(
                "race.txt",
                format!("worker-{worker}\n").as_bytes(),
                Some(&parent_oid),
                &format!("race commit {worker}"),
            );
            let body = build_receive_pack_body(&parent_oid, &oid, "refs/heads/main", &objs);
            let outcome = comp
                .git_receive_pack("acme", "concurrent", &body)
                .await
                .expect("receive-pack call");
            (oid, outcome)
        });
    }

    let mut committed_winners = Vec::new();
    let mut rejected_losers = 0_usize;
    while let Some(res) = same_ref_set.join_next().await {
        let (oid, outcome) = res.expect("task join");
        if outcome.committed {
            committed_winners.push(oid);
        } else {
            rejected_losers += 1;
            assert_eq!(outcome.rejected_refs.len(), 1);
            assert!(
                outcome.rejected_refs[0].1.contains("cas mismatch"),
                "expected cas mismatch reason, got {:?}",
                outcome.rejected_refs[0]
            );
        }
    }
    assert_eq!(
        committed_winners.len(),
        1,
        "exactly 1 of 50 concurrent same-ref writers must win Per-Ref CAS"
    );
    assert_eq!(rejected_losers, 49);

    let main_ref = store
        .get_git_ref("acme/concurrent", "refs/heads/main")
        .expect("get ref")
        .expect("main exists");
    assert_eq!(main_ref.oid, committed_winners[0]);
    assert_eq!(main_ref.version, 2);

    // Scenario B: 50 concurrent agents push to 50 DISTINCT refs simultaneously
    // (`refs/heads/agent-00`..`refs/heads/agent-49`) -> ZERO file-lock failures,
    // ALL 50 succeed atomically with 0 lost updates and monotonic `git_wal` seqs!
    let mut multi_branch_set = JoinSet::new();
    let committed_counter = Arc::new(AtomicUsize::new(0));
    for worker in 0..50_usize {
        let comp = Arc::clone(&companion);
        let parent_oid = main_ref.oid.clone();
        let counter = Arc::clone(&committed_counter);
        multi_branch_set.spawn(async move {
            let ref_name = format!("refs/heads/agent-{worker:02}");
            let (oid, objs) = make_commit_bundle(
                &format!("agent_{worker}.txt"),
                format!("agent output {worker}\n").as_bytes(),
                Some(&parent_oid),
                &format!("agent {worker} step"),
            );
            let body = build_receive_pack_body(ZERO_OID, &oid, &ref_name, &objs);
            let outcome = comp
                .git_receive_pack("acme", "concurrent", &body)
                .await
                .expect("branch push");
            assert!(outcome.committed, "distinct ref {ref_name} must commit");
            counter.fetch_add(1, Ordering::Relaxed);
            (ref_name, oid)
        });
    }

    let mut expected_branches = BTreeMap::new();
    while let Some(res) = multi_branch_set.join_next().await {
        let (r, o) = res.expect("join");
        expected_branches.insert(r, o);
    }
    assert_eq!(committed_counter.load(Ordering::Relaxed), 50);

    let all_refs = store.list_git_refs("acme/concurrent").expect("list refs");
    assert_eq!(all_refs.len(), 51); // main + 50 agent branches
    for (r, expected_oid) in expected_branches {
        let stored = store
            .get_git_ref("acme/concurrent", &r)
            .expect("get")
            .expect("present");
        assert_eq!(stored.oid, expected_oid);
        assert_eq!(stored.version, 1);
    }

    // Verify immutable WAL seq monotonicity (init + 1 same-ref winner + 50 branch pushes = 52).
    let wal = store.list_git_wal("acme/concurrent").expect("wal");
    assert_eq!(wal.len(), 52);
    for (idx, entry) in wal.iter().enumerate() {
        assert_eq!(entry.seq, u64::try_from(idx + 1).expect("seq"));
        assert!(entry.pack_cas_ref.starts_with("git/packs/"));
    }
}

// ============================================================================
// 4. Real Smart HTTP (`info/refs`, `receive-pack`, `upload-pack`) &
//    Virtual `refs/live/<branch>` 0-VM-Boot Synthesis + Fail-Closed Rejection
// ============================================================================

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn smart_http_push_fetch_and_live_ref_zero_vm_boot_synthesis_and_fail_closed_security() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let cas = Arc::new(InMemoryCasStore::new());
    let mabox = Arc::new(Phase2MockMabox::new());
    let (seed_oid, _seed_objs) =
        make_commit_bundle("src/lib.rs", b"pub fn v() -> u32 { 1 }\n", None, "seed");
    let github = Arc::new(MinimalGitHubMock::new(&seed_oid));

    let companion = Arc::new(ForgeCompanion::new(
        store.clone(),
        mabox.clone(),
        github,
        cas,
        "preview.mabox.local",
        None,
    ));

    // Register mirror + run multi-harness so we get an attempt with `refs/live/issue-7-codex`
    let _ = companion
        .register_mirror(RegisterMirrorRequest {
            repo: "acme/shop".to_owned(),
            sync_mode: MirrorSyncMode::Bidirectional,
            default_branch: Some("main".to_owned()),
            bake_now: true,
            local_only: false,
        })
        .await
        .expect("register mirror");

    let run = companion
        .run_issue_multi_harness(RunIssueRequest {
            repo_id: "acme/shop".to_owned(),
            issue_id: "issue/7".to_owned(),
            harnesses: vec!["codex".to_owned()],
            verify: true,
            prompt: Some("Add feature".to_owned()),
            pr_number: None,
            owner: Some("alice".to_owned()),
            solve_cmd: None,
            verify_cmd: None,
        })
        .await
        .expect("run issue");
    let live_sandbox_id = run.attempts[0].sandbox_id.clone();

    // Populate Dormant `dormant_upper/` files for the sandbox!
    let mut dormant_files = BTreeMap::new();
    dormant_files.insert(
        "src/main.rs".to_owned(),
        b"fn main() { println!(\"live\"); }\n".to_vec(),
    );
    dormant_files.insert(
        "Cargo.toml".to_owned(),
        b"[package]\nname = \"live\"\n".to_vec(),
    );
    mabox.set_dormant_workspace(
        &live_sandbox_id,
        vec![
            DormantFileEntry {
                path: "src/main.rs".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 33,
                mode: 0o100_644,
                symlink_target: None,
            },
            DormantFileEntry {
                path: "Cargo.toml".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 24,
                mode: 0o100_644,
                symlink_target: None,
            },
        ],
        dormant_files,
    );

    // Start real HTTP `mabox-git-server` on ephemeral port!
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server_handle = tokio::spawn(server::serve_listener(listener, Arc::clone(&companion)));
    let http = reqwest::Client::new();
    let base = format!("http://{addr}");

    // 1. Push a new commit onto `refs/heads/main` (updating from baked `seed_oid`!) via Smart HTTP!
    let (next_oid, next_objs) = make_commit_bundle(
        "src/lib.rs",
        b"pub fn v() -> u32 { 2 }\n",
        Some(&seed_oid),
        "push v2",
    );
    let push_body = build_receive_pack_body(&seed_oid, &next_oid, "refs/heads/main", &next_objs);
    let push_resp = http
        .post(format!("{base}/git/acme/shop.git/git-receive-pack"))
        .body(push_body)
        .send()
        .await
        .expect("receive-pack HTTP");
    assert_eq!(push_resp.status(), 200);
    assert_eq!(
        push_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/x-git-receive-pack-result")
    );
    let push_bytes = push_resp.bytes().await.expect("body");
    let push_text = String::from_utf8_lossy(&push_bytes);
    assert!(push_text.contains("unpack ok"));
    assert!(push_text.contains("ok refs/heads/main"));

    // Also store a step ref and notes ref via Per-Ref CAS so info/refs advertises all 4 ref families.
    let _ = store
        .cas_update_git_ref(
            "acme/shop",
            "refs/mabox/steps/main/001",
            None,
            &next_oid,
            "cas://empty/meta",
            100,
        )
        .expect("step ref");
    let _ = store
        .cas_update_git_ref(
            "acme/shop",
            "refs/notes/mabox",
            None,
            &next_oid,
            "cas://empty/meta",
            101,
        )
        .expect("notes ref");
    let mut chg_with_sha1 = run.change.clone();
    chg_with_sha1.head_commit_sha.clone_from(&next_oid);
    store.upsert_change(&chg_with_sha1).expect("update change");

    // 2. Verify `GET .../info/refs?service=git-upload-pack` advertises:
    //    HEAD, refs/heads/main, refs/changes/<id>/head, refs/mabox/steps/main/001,
    //    refs/notes/mabox, AND virtual refs/live/issue-7-codex with ZERO additional VM exec!
    let execs_before_info = mabox.exec_count();
    let info_resp = http
        .get(format!(
            "{base}/git/acme/shop.git/info/refs?service=git-upload-pack"
        ))
        .send()
        .await
        .expect("info/refs HTTP");
    assert_eq!(info_resp.status(), 200);
    assert_eq!(
        info_resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/x-git-upload-pack-advertisement")
    );
    let info_bytes = info_resp.bytes().await.expect("info bytes");
    assert_eq!(
        mabox.exec_count(),
        execs_before_info,
        "refs/live/* synthesis must NEVER boot a VM or call exec!"
    );

    let (pkts, _) = parse_pkt_lines(&info_bytes, false).expect("parse info/refs pkt-lines");
    let advertised_lines: Vec<String> = pkts
        .into_iter()
        .filter_map(|p| match p {
            PktLine::Data(d) => Some(String::from_utf8_lossy(&d).into_owned()),
            _ => None,
        })
        .collect();
    assert!(
        advertised_lines
            .iter()
            .any(|l| l.contains("refs/heads/main"))
    );
    assert!(
        advertised_lines
            .iter()
            .any(|l| l.contains(&format!("refs/changes/{}/head", run.change.change_id)))
    );
    assert!(
        advertised_lines
            .iter()
            .any(|l| l.contains("refs/mabox/steps/main/001"))
    );
    assert!(
        advertised_lines
            .iter()
            .any(|l| l.contains("refs/notes/mabox"))
    );
    let live_line = advertised_lines
        .iter()
        .find(|l| l.contains("refs/live/issue-7-codex"))
        .expect("virtual refs/live/issue-7-codex must be advertised");
    let live_oid = live_line
        .split_whitespace()
        .next()
        .expect("live oid")
        .to_owned();

    // 3. Fetch BOTH `refs/heads/main` and synthesized `refs/live/issue-7-codex` over HTTP `git-upload-pack`!
    let mut upload_req = Vec::new();
    upload_req.extend_from_slice(
        &encode_pkt_line(format!("want {next_oid}\n").as_bytes()).expect("want"),
    );
    upload_req.extend_from_slice(
        &encode_pkt_line(format!("want {live_oid}\n").as_bytes()).expect("want live"),
    );
    push_flush_pkt(&mut upload_req);
    upload_req.extend_from_slice(&encode_pkt_line(b"done\n").expect("done"));

    let fetch_resp = http
        .post(format!("{base}/git/acme/shop.git/git-upload-pack"))
        .body(upload_req)
        .send()
        .await
        .expect("upload-pack HTTP");
    assert_eq!(fetch_resp.status(), 200);
    let fetch_bytes = fetch_resp.bytes().await.expect("fetch bytes");
    assert_eq!(
        mabox.exec_count(),
        execs_before_info,
        "fetching refs/live/* must remain 0 VM boot!"
    );
    // Response starts with `0008NAK\n` followed by packfile v2 bytes!
    assert_eq!(&fetch_bytes[..8], b"0008NAK\n");
    let fetched_objs = parse_packfile_v2(&fetch_bytes[8..], |_| None).expect("parse fetched pack");
    assert!(fetched_objs.iter().any(|o| o.oid_hex() == next_oid));
    assert!(fetched_objs.iter().any(|o| o.oid_hex() == live_oid));
    assert!(
        fetched_objs
            .iter()
            .any(|o| o.kind == GitObjectKind::Blob
                && o.data == b"fn main() { println!(\"live\"); }\n")
    );

    // 4. Attempting to push directly to read-only `refs/live/*` MUST be rejected fail-closed (403)!
    let bad_push = build_receive_pack_body(ZERO_OID, &next_oid, "refs/live/hijack", &next_objs);
    let bad_resp = http
        .post(format!("{base}/git/acme/shop.git/git-receive-pack"))
        .body(bad_push)
        .send()
        .await
        .expect("bad push HTTP");
    assert_eq!(bad_resp.status(), 403);

    server_handle.abort();
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn live_ref_synthesis_fails_closed_on_git_hooks_env_traversal_escaping_symlinks_and_oversize()
{
    let cases: Vec<(&str, DormantFileEntry)> = vec![
        (
            ".git/hooks",
            DormantFileEntry {
                path: ".git/hooks/post-checkout".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 20,
                mode: 0o100_755,
                symlink_target: None,
            },
        ),
        (
            ".git/config",
            DormantFileEntry {
                path: ".git/config".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 12,
                mode: 0o100_644,
                symlink_target: None,
            },
        ),
        (
            ".env",
            DormantFileEntry {
                path: ".env".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 16,
                mode: 0o100_644,
                symlink_target: None,
            },
        ),
        (
            ".env.local",
            DormantFileEntry {
                path: "config/.env.production".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 16,
                mode: 0o100_644,
                symlink_target: None,
            },
        ),
        (
            "dotdot",
            DormantFileEntry {
                path: "src/../../etc/passwd".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 16,
                mode: 0o100_644,
                symlink_target: None,
            },
        ),
        (
            "escaping symlink",
            DormantFileEntry {
                path: "src/link".to_owned(),
                kind: DormantEntryKind::Symlink,
                size_bytes: 0,
                mode: 0o120_000,
                symlink_target: Some("../../etc/shadow".to_owned()),
            },
        ),
        (
            "symlink into .git/hooks",
            DormantFileEntry {
                path: "hook-link".to_owned(),
                kind: DormantEntryKind::Symlink,
                size_bytes: 0,
                mode: 0o120_000,
                symlink_target: Some(".git/hooks/pre-commit".to_owned()),
            },
        ),
        (
            "oversize blob",
            DormantFileEntry {
                path: "weights.bin".to_owned(),
                kind: DormantEntryKind::File,
                size_bytes: 2048,
                mode: 0o100_644,
                symlink_target: None,
            },
        ),
    ];

    let limits = LiveSynthesisLimits {
        max_blob_bytes: 1024,
        max_total_bytes: 4096,
        max_entries: 64,
    };

    for (label, bad_entry) in cases {
        let mabox = Phase2MockMabox::new();
        mabox.set_dormant_workspace("sb-sec", vec![bad_entry], BTreeMap::new());
        let err = synthesize_live_ref(&mabox, "sb-sec", "feat", "/workspace", None, &limits)
            .await
            .expect_err(&format!("case {label} MUST fail closed"));
        assert!(
            matches!(
                err,
                LiveRefError::ForbiddenPath { .. }
                    | LiveRefError::EscapingSymlink { .. }
                    | LiveRefError::OversizeBlob { .. }
            ),
            "unexpected error for {label}: {err}"
        );
        assert_eq!(mabox.exec_count(), 0);
    }
}

// ============================================================================
// 5. Pure Sans-I/O Speculative CoW Merge Queue FSM & HTTP `/v1/changes/{id}/merge`
// ============================================================================

fn mk_node(
    change_id: &str,
    parent: Option<&str>,
    head: &str,
    conflict_state: ConflictState,
) -> ForgeChangeNode {
    ForgeChangeNode {
        change_id: change_id.to_owned(),
        repo_id: "acme/shop".to_owned(),
        parent_change_id: parent.map(str::to_owned),
        head_commit_sha: head.to_owned(),
        base_commit_sha: "0000000000000000000000000000000000000001".to_owned(),
        conflict_state,
        status: ChangeStatus::Ready,
        freshness: VerificationFreshness::Current,
        revision: 1,
        review_comments: vec!["lgtm after nit".to_owned()],
        binding_ref: Some(format!("bind-{change_id}")),
        attestation_sig: Some(format!("sig-{change_id}")),
    }
}

#[test]
#[allow(clippy::too_many_lines)]
fn merge_queue_fsm_handles_parallel_speculation_mid_queue_eviction_stacked_invalidation_and_cas_retry()
 {
    let mut fsm = ForgeMergeQueueFsm::new(
        "acme/shop",
        "main",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        1,
        "tmpl-main-v1",
    );

    // Register MR1, MR2, MR3 (independent) + MR4 (stacked on MR1).
    fsm.register_change(mk_node("mr-1", None, "1111", ConflictState::Clean))
        .expect("reg mr-1");
    fsm.register_change(mk_node("mr-2", None, "2222", ConflictState::Clean))
        .expect("reg mr-2");
    fsm.register_change(mk_node("mr-3", None, "3333", ConflictState::Clean))
        .expect("reg mr-3");
    fsm.register_change(mk_node("mr-4", Some("mr-1"), "4444", ConflictState::Clean))
        .expect("reg mr-4");
    fsm.check_invariants().expect("inv");

    // 1. Cycle detection fail-closed (reparenting mr-1 under mr-4 creates mr-1 -> mr-4 -> mr-1).
    let cycle_err = fsm
        .reparent_change("mr-1", Some("mr-4".to_owned()))
        .expect_err("DAG cycle must fail closed");
    assert!(matches!(cycle_err, MergeQueueError::CycleDetected { .. }));

    // 2. First-class conflict state fail-closed: conflicted MR strictly rejected from queue!
    fsm.register_change(mk_node("mr-bad", None, "9999", ConflictState::Conflicted))
        .expect("reg conflicted");
    let conflict_err = fsm
        .enqueue("mr-bad")
        .expect_err("conflicted change must be rejected fail-closed");
    assert!(matches!(conflict_err, MergeQueueError::ConflictedChange(_)));

    // 3. Stacked MR ordering: mr-4 cannot enqueue before parent mr-1!
    let order_err = fsm
        .enqueue("mr-4")
        .expect_err("stacked child cannot enqueue before parent");
    assert!(matches!(
        order_err,
        MergeQueueError::ParentNotQueuedOrMerged { .. }
    ));

    // 4. Immutable JJ-style Change-ID amend/rebase on mr-1 preserves comments/bindings/attestation
    //    AND cascades invalidation to stacked child mr-4!
    let invalidated = fsm
        .amend_or_rebase_change(
            "mr-1",
            "1111-v2".to_owned(),
            "aaaa".to_owned(),
            ConflictState::Clean,
        )
        .expect("amend mr-1");
    assert_eq!(invalidated, vec!["mr-4".to_owned()]);
    let mr1 = &fsm.changes["mr-1"];
    assert_eq!(mr1.revision, 2);
    assert_eq!(mr1.review_comments, vec!["lgtm after nit"]);
    assert_eq!(mr1.binding_ref.as_deref(), Some("bind-mr-1"));
    assert_eq!(mr1.attestation_sig.as_deref(), Some("sig-mr-1"));
    assert_eq!(
        fsm.changes["mr-4"].freshness,
        VerificationFreshness::NeedsRebaseAndVerify
    );
    fsm.check_invariants().expect("inv after amend");

    // 5. Enqueue [mr-1, mr-2, mr-3] and plan parallel speculative CoW forks!
    fsm.enqueue("mr-1").expect("enq mr-1");
    fsm.enqueue("mr-2").expect("enq mr-2");
    fsm.enqueue("mr-3").expect("enq mr-3");
    let plans = fsm.plan_speculations();
    assert_eq!(plans.len(), 3);
    assert_eq!(
        plans[0].included_changes,
        vec![("mr-1".to_owned(), "1111-v2".to_owned())]
    );
    assert_eq!(
        plans[1].included_changes,
        vec![
            ("mr-1".to_owned(), "1111-v2".to_owned()),
            ("mr-2".to_owned(), "2222".to_owned()),
        ]
    );
    assert_eq!(
        plans[2].included_changes,
        vec![
            ("mr-1".to_owned(), "1111-v2".to_owned()),
            ("mr-2".to_owned(), "2222".to_owned()),
            ("mr-3".to_owned(), "3333".to_owned()),
        ]
    );
    fsm.check_invariants().expect("inv after plan");

    // 6. Mid-queue out-of-order failure bisection:
    //    Suppose slot 1 (`main+MR1+MR2`) fails BEFORE slot 0 (`main+MR1`) finishes!
    //    FSM marks slot 1 `SuspectFailed` and does NOT evict MR2 yet.
    let res_suspect = fsm
        .record_speculation_result(
            plans[1].speculation_id,
            false,
            None,
            Some("test failed".to_owned()),
        )
        .expect("record slot 1 fail");
    assert_eq!(res_suspect.evicted_changes, Vec::<String>::new());
    assert_eq!(
        fsm.speculations[&plans[1].speculation_id].phase,
        SpeculationPhase::SuspectFailed
    );
    assert_eq!(fsm.queue, vec!["mr-1", "mr-2", "mr-3"]);

    // Now slot 0 (`main+MR1`) PASSES -> MR2 is proven culprit!
    // ONLY MR2 is evicted; MR1 is ready to CAS-commit; MR3 is preserved in queue!
    let res_bisect = fsm
        .record_speculation_result(
            plans[0].speculation_id,
            true,
            Some("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()),
            None,
        )
        .expect("record slot 0 pass");
    assert_eq!(res_bisect.evicted_changes, vec!["mr-2".to_owned()]);
    assert_eq!(res_bisect.preserved_downstream, vec!["mr-3".to_owned()]);
    assert_eq!(fsm.queue, vec!["mr-1", "mr-3"]);
    let cas_intent = res_bisect
        .ready_for_cas_commit
        .expect("mr-1 ready for CAS commit");
    assert_eq!(cas_intent.change_id, "mr-1");
    fsm.check_invariants().expect("inv after bisect");

    // Re-plan creates `main + MR1 + MR3` cleanly without MR2!
    let replanned = fsm.plan_speculations();
    assert_eq!(replanned.len(), 1);
    assert_eq!(
        replanned[0].included_changes,
        vec![
            ("mr-1".to_owned(), "1111-v2".to_owned()),
            ("mr-3".to_owned(), "3333".to_owned()),
        ]
    );

    // Mark `main + MR1 + MR3` as Passed BEFORE committing MR1 -> test fast-forward!
    let _ = fsm
        .record_speculation_result(
            replanned[0].speculation_id,
            true,
            Some("cccccccccccccccccccccccccccccccccccccccc".to_owned()),
            None,
        )
        .expect("record mr1+mr3 pass");

    // Commit MR1 via CAS -> MR3 is fast-forwarded onto `bbbb...` and IMMEDIATELY ready to CAS-commit!
    let next_intent = fsm
        .on_cas_commit_succeeded(
            "mr-1",
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            2,
            Some("tmpl-main-v2".to_owned()),
        )
        .expect("commit mr-1")
        .expect("mr-3 fast-forwarded and immediately ready!");
    assert_eq!(next_intent.change_id, "mr-3");
    assert_eq!(
        next_intent.expected_main_oid,
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    );
    assert_eq!(next_intent.expected_main_version, 2);
    fsm.check_invariants().expect("inv after fast-forward");

    // 7. Concurrent `main` advancement causes CAS conflict on MR3 ->
    //    `on_cas_conflict` cancels stale speculation and re-plans MR3 onto fresh `dddd...`!
    let retry_plans = fsm.on_cas_conflict(
        "dddddddddddddddddddddddddddddddddddddddd".to_owned(),
        3,
        Some("tmpl-main-v3".to_owned()),
    );
    assert_eq!(retry_plans.len(), 1);
    assert_eq!(
        retry_plans[0].base_main_oid,
        "dddddddddddddddddddddddddddddddddddddddd"
    );
    assert_eq!(retry_plans[0].base_main_version, 3);
    assert_eq!(
        retry_plans[0].included_changes,
        vec![("mr-3".to_owned(), "3333".to_owned())]
    );
    fsm.check_invariants()
        .expect("inv after cas conflict retry");
}

#[tokio::test]
async fn http_merge_endpoint_drives_speculative_cow_verification_and_per_ref_cas_commit() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let cas = Arc::new(InMemoryCasStore::new());
    let mabox = Arc::new(Phase2MockMabox::new());
    let main_oid = "1010101010101010101010101010101010101010";
    let github = Arc::new(MinimalGitHubMock::new(main_oid));

    let companion = Arc::new(ForgeCompanion::new(
        store.clone(),
        mabox.clone(),
        github,
        cas,
        "preview.mabox.local",
        None,
    ));

    let _ = companion
        .register_mirror(RegisterMirrorRequest {
            repo: "acme/shop".to_owned(),
            sync_mode: MirrorSyncMode::Bidirectional,
            default_branch: Some("main".to_owned()),
            bake_now: true,
            local_only: false,
        })
        .await
        .expect("mirror");

    let run = companion
        .run_issue_multi_harness(RunIssueRequest {
            repo_id: "acme/shop".to_owned(),
            issue_id: "issue/42".to_owned(),
            harnesses: vec!["codex".to_owned()],
            verify: true,
            prompt: Some("Implement payment fix".to_owned()),
            pr_number: Some(42),
            owner: Some("alice".to_owned()),
            solve_cmd: None,
            verify_cmd: None,
        })
        .await
        .expect("run");

    // Start HTTP server and call `POST /v1/changes/mr%2F42/merge`.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(server::serve_listener(listener, Arc::clone(&companion)));
    let http = reqwest::Client::new();

    let resp = http
        .post(format!("http://{addr}/v1/changes/mr%2F42/merge"))
        .header("content-type", "application/json")
        .body(b"{}".to_vec())
        .send()
        .await
        .expect("merge HTTP");
    assert_eq!(resp.status(), 200);
    let resp_bytes = resp.bytes().await.expect("merge bytes");
    let body: Value = serde_json::from_slice(&resp_bytes).expect("merge json");
    assert_eq!(
        body["change_id"].as_str(),
        Some(run.change.change_id.as_str())
    );
    assert_eq!(body["status"].as_str(), Some("merged"));
    assert_eq!(body["main_ref_version"].as_u64(), Some(2));
    let merged_sha = body["merged_commit_sha"].as_str().expect("merged sha");
    assert_ne!(merged_sha, main_oid);

    let updated_main = store
        .get_git_ref("acme/shop", "refs/heads/main")
        .expect("get ref")
        .expect("main ref");
    assert_eq!(updated_main.oid, merged_sha);
    assert_eq!(updated_main.version, 2);

    srv.abort();
}

// ============================================================================
// 6. Phase 3 `ExecutableTrajectory` RLVR/DPO/SFT Exporter & Fail-Closed Gates
// ============================================================================

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn seed_trajectory(
    store: &SqliteForgeStore,
    cas: &InMemoryCasStore,
    repo_id: &str,
    tenant_id: &str,
    repo_opt_in: bool,
    trace_id: &str,
    change_id: &str,
    traj_opt_in: bool,
    created_at_ms: u64,
    with_human_feedback: bool,
) {
    let mirror = GitHubMirror {
        repo_id: repo_id.to_owned(),
        owner: repo_id.split('/').next().unwrap_or("org").to_owned(),
        repo: repo_id.split('/').nth(1).unwrap_or("repo").to_owned(),
        default_branch: "main".to_owned(),
        sync_mode: MirrorSyncMode::PullOnly,
        current_main_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
        current_main_template_id: Some("tmpl-golden-1".to_owned()),
        last_synced_at_ms: created_at_ms,
        created_at_ms,
    };
    store.upsert_mirror(&mirror).expect("mirror");
    store
        .upsert_repo_policy(&mabox_git::RepoPolicy {
            repo_id: repo_id.to_owned(),
            tenant_id: tenant_id.to_owned(),
            export_for_training: repo_opt_in,
            updated_at_ms: created_at_ms,
        })
        .expect("policy");
    store
        .upsert_change(&ChangeRecord {
            change_id: change_id.to_owned(),
            repo_id: repo_id.to_owned(),
            parent_change_id: None,
            intent_id: None,
            pr_number: None,
            head_commit_sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            base_commit_sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            conflict_state: ConflictState::Clean,
            status: ChangeStatus::Merged,
            staged_effects: Vec::new(),
            updated_at_ms: created_at_ms,
        })
        .expect("change");

    let mut traj = ExecutableTrajectory::new(
        trace_id.to_owned(),
        change_id.to_owned(),
        Some(format!("intent-{change_id}")),
        TrajectoryEnv {
            repo_commit: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned(),
            base_template_cas: "cas://templates/golden-sha256-9999".to_owned(),
            harness_id_version: "codex@1.0".to_owned(),
            isolation_class: "micro_vm".to_owned(),
        },
        vec![
            TrajectoryAttemptNode {
                attempt_id: format!("att-win-{trace_id}"),
                parent_step_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                harness_ref: "codex".to_owned(),
                turns: vec![TrajectoryTurn {
                    seq: 1,
                    role: "user".to_owned(),
                    content: "Fix pagination off-by-one".to_owned(),
                    timestamp_ms: created_at_ms,
                }],
                tool_io: vec![ToolIoEvent {
                    seq: 1,
                    tool: "mabox.verify".to_owned(),
                    input_summary: "cargo test --locked".to_owned(),
                    output_summary: "ok (placeholder MABOX_SECRET_DB_URL)".to_owned(),
                    exit_code: Some(0),
                }],
                step_commits: vec!["bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_owned()],
                verifier_exit_code: Some(0),
                verifier_passed: true,
                selected: true,
            },
            TrajectoryAttemptNode {
                attempt_id: format!("att-fail-{trace_id}"),
                parent_step_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned()),
                harness_ref: "claude-code".to_owned(),
                turns: vec![TrajectoryTurn {
                    seq: 1,
                    role: "user".to_owned(),
                    content: "Fix pagination off-by-one".to_owned(),
                    timestamp_ms: created_at_ms,
                }],
                tool_io: vec![ToolIoEvent {
                    seq: 1,
                    tool: "mabox.verify".to_owned(),
                    input_summary: "cargo test --locked".to_owned(),
                    output_summary: "assertion failed: page_size == 10".to_owned(),
                    exit_code: Some(1),
                }],
                step_commits: vec!["cccccccccccccccccccccccccccccccccccccccc".to_owned()],
                verifier_exit_code: Some(1),
                verifier_passed: false,
                selected: false,
            },
        ],
        Some(ExecutionAttestation {
            attestation_id: format!("att-{trace_id}"),
            key_id: "node-k1".to_owned(),
            algorithm: "ed25519".to_owned(),
            template_digest: "sha256:9999".to_owned(),
            harness_digest: Some("sha256:8888".to_owned()),
            input_checkpoint: None,
            output_checkpoint: Some("cp-1".to_owned()),
            egress_hosts: Vec::new(),
            exit_code: 0,
            signature_hex: "001122334455".to_owned(),
            issued_at_ms: created_at_ms,
            signed_envelope: None,
        }),
        created_at_ms,
    )
    .with_tenant(tenant_id);
    traj.training_opt_in = traj_opt_in;
    if with_human_feedback {
        traj.human_feedback = HumanFeedback {
            review_comments: vec!["handle empty page cleanly".to_owned()],
            takeover_acp_diff: Some(
                "diff --git a/src/page.rs b/src/page.rs\n+if n == 0 { return Ok(vec![]); }\n"
                    .to_owned(),
            ),
            final_merged_commit: Some("dddddddddddddddddddddddddddddddddddddddd".to_owned()),
        };
    }

    let blob = traj.encode_ndjson_zstd(&[]).expect("encode");
    let blob_ref = cas.put_blob("traces", &blob).expect("put cas");
    store
        .upsert_trajectory(&TrajectoryRecord {
            trace_id: trace_id.to_owned(),
            change_id: change_id.to_owned(),
            base_template_cas: "cas://templates/golden-sha256-9999".to_owned(),
            harness_ref: "codex".to_owned(),
            blob_cas_ref: blob_ref,
            attempts_summary_json: "[]".to_owned(),
            human_diff_cas_ref: None,
            training_opt_in: traj_opt_in,
            created_at_ms,
        })
        .expect("upsert traj");
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn dataset_exporter_enforces_opt_in_tenant_isolation_formats_and_secret_leak_audit() {
    let store = Arc::new(SqliteForgeStore::open_in_memory().expect("sqlite"));
    let cas = Arc::new(InMemoryCasStore::new());
    let now_ms = 1_750_000_000_000_u64;

    // 1. Eligible opted-in trajectory for tenant `acme` (with human feedback + failed sibling).
    seed_trajectory(
        &store,
        &cas,
        "acme/app",
        "acme",
        true,
        "tr-acme-ok",
        "chg-acme-1",
        true,
        now_ms - 1_000,
        true,
    );
    // 2. Opted-OUT trajectory for tenant `acme` (`training_opt_in = false` -> MUST be skipped!).
    seed_trajectory(
        &store,
        &cas,
        "acme/app",
        "acme",
        true,
        "tr-acme-optout",
        "chg-acme-2",
        false,
        now_ms - 1_000,
        false,
    );
    // 3. Opted-in trajectory for OTHER tenant `globex` (MUST NOT mix into `acme` export!).
    seed_trajectory(
        &store,
        &cas,
        "globex/secret-repo",
        "globex",
        true,
        "tr-globex-ok",
        "chg-globex-1",
        true,
        now_ms - 1_000,
        true,
    );

    let req = DatasetExportRequest {
        tenant_id: "acme".to_owned(),
        formats: vec![DatasetFormat::Rlvr, DatasetFormat::Dpo, DatasetFormat::Sft],
        repo_id: None,
        trace_ids: Vec::new(),
        since: Some("7d".to_owned()),
        out_path: Some("s3://acme-train/week-49/".to_owned()),
        forbidden_literals: Vec::new(),
    };
    let resp = export_datasets(&store, cas.as_ref(), &req, now_ms).expect("export acme");
    assert_eq!(resp.tenant_id, "acme");
    assert_eq!(resp.total_scanned, 3);
    assert_eq!(resp.exported_trajectories, 1);
    assert_eq!(resp.skipped_opt_out, 1);
    assert_eq!(resp.skipped_other_tenant, 1);

    // RLVR: 2 attempts (reward 1.0 and 0.0), bound to replayable `base_template_cas` & signed attestation.
    let rlvr_lines: Vec<Value> = resp.datasets_jsonl["rlvr"]
        .lines()
        .map(|l| serde_json::from_str(l).expect("rlvr json"))
        .collect();
    assert_eq!(rlvr_lines.len(), 2);
    assert!(rlvr_lines.iter().all(|v| v["tenant_id"] == "acme"));
    assert!(
        rlvr_lines
            .iter()
            .all(|v| v["env"]["base_template_cas"] == "cas://templates/golden-sha256-9999")
    );
    assert_eq!(rlvr_lines[0]["reward"].as_f64(), Some(1.0));
    assert_eq!(rlvr_lines[1]["reward"].as_f64(), Some(0.0));
    assert_eq!(
        rlvr_lines[0]["attestation"]["signature_hex"],
        "001122334455"
    );

    // DPO: 2 pairs — 1 `human_takeover` + 1 `exploration_tree` sibling pair!
    let dpo_lines: Vec<Value> = resp.datasets_jsonl["dpo"]
        .lines()
        .map(|l| serde_json::from_str(l).expect("dpo json"))
        .collect();
    assert_eq!(dpo_lines.len(), 2);
    assert!(dpo_lines.iter().any(|v| {
        v["pair_source"] == "human_takeover"
            && v["chosen"]["final_merged_commit"] == "dddddddddddddddddddddddddddddddddddddddd"
            && v["critique"][0] == "handle empty page cleanly"
    }));
    assert!(dpo_lines.iter().any(|v| {
        v["pair_source"] == "exploration_tree"
            && v["chosen"]["attempt_id"] == "att-win-tr-acme-ok"
            && v["rejected"]["attempt_id"] == "att-fail-tr-acme-ok"
    }));

    // SFT: strictly successful verified trajectories only (1 record, excludes failed sibling)!
    let sft_lines: Vec<Value> = resp.datasets_jsonl["sft"]
        .lines()
        .map(|l| serde_json::from_str(l).expect("sft json"))
        .collect();
    assert_eq!(sft_lines.len(), 1);
    assert_eq!(sft_lines[0]["attempt_id"], "att-win-tr-acme-ok");

    // Explicit cross-tenant request MUST fail closed with CrossTenantViolation!
    let cross_req = DatasetExportRequest {
        tenant_id: "acme".to_owned(),
        formats: vec![DatasetFormat::Rlvr],
        repo_id: None,
        trace_ids: vec!["tr-globex-ok".to_owned()],
        since: None,
        out_path: None,
        forbidden_literals: Vec::new(),
    };
    let cross_err = export_datasets(&store, cas.as_ref(), &cross_req, now_ms)
        .expect_err("cross-tenant export must fail closed");
    assert!(matches!(
        cross_err,
        DatasetExportError::CrossTenantViolation { .. }
    ));

    // Final secret-redaction audit pass: craft a raw unredacted zstd-NDJSON blob directly in CAS
    // (simulating bypassed redaction) and prove the exporter FAILS CLOSED with `SecretLeakDetected`!
    let raw_leaked_ndjson = format!(
        "{}\n{}\n",
        json!({
            "record_type": "trajectory_header",
            "schema_version": 1,
            "trace_id": "tr-leaked",
            "change_id": "chg-acme-1",
            "intent_id": null,
            "tenant_id": "acme",
            "env": {
                "repo_commit": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "base_template_cas": "cas://templates/golden-sha256-9999",
                "harness_id_version": "codex",
                "isolation_class": "micro_vm"
            },
            "human_feedback": {},
            "attestation": null,
            "training_opt_in": true,
            "created_at_ms": now_ms
        }),
        json!({
            "record_type": "attempt_node",
            "attempt": {
                "attempt_id": "att-leak",
                "harness_ref": "codex",
                "turns": [{
                    "seq": 1,
                    "role": "assistant",
                    "content": "leaked token ghp_rawUnredactedSecretValue999999",
                    "timestamp_ms": now_ms
                }],
                "tool_io": [],
                "step_commits": [],
                "verifier_exit_code": 0,
                "verifier_passed": true,
                "selected": true
            }
        })
    );
    let leaked_zstd = zstd::encode_all(raw_leaked_ndjson.as_bytes(), 3).expect("zstd");
    let leaked_ref = cas.put_blob("traces", &leaked_zstd).expect("put leaked");
    store
        .upsert_trajectory(&TrajectoryRecord {
            trace_id: "tr-leaked".to_owned(),
            change_id: "chg-acme-1".to_owned(),
            base_template_cas: "cas://templates/golden-sha256-9999".to_owned(),
            harness_ref: "codex".to_owned(),
            blob_cas_ref: leaked_ref,
            attempts_summary_json: "[]".to_owned(),
            human_diff_cas_ref: None,
            training_opt_in: true,
            created_at_ms: now_ms,
        })
        .expect("upsert leaked");

    let leak_req = DatasetExportRequest {
        tenant_id: "acme".to_owned(),
        formats: vec![DatasetFormat::Sft],
        repo_id: None,
        trace_ids: vec!["tr-leaked".to_owned()],
        since: None,
        out_path: None,
        forbidden_literals: Vec::new(),
    };
    let leak_err = export_datasets(&store, cas.as_ref(), &leak_req, now_ms)
        .expect_err("raw secret in exported record MUST fail closed");
    assert!(matches!(
        leak_err,
        DatasetExportError::SecretLeakDetected {
            format: DatasetFormat::Sft,
            ..
        }
    ));

    // Also test HTTP `POST /v1/datasets/export` end-to-end (403 on secret leak, 200 on clean trace)!
    let mabox = Arc::new(Phase2MockMabox::new());
    let github = Arc::new(MinimalGitHubMock::new(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ));
    let companion = Arc::new(
        ForgeCompanion::new(store, mabox, github, cas, "preview.mabox.local", None)
            .with_tenant("acme"),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let srv = tokio::spawn(server::serve_listener(listener, companion));
    let http = reqwest::Client::new();

    let leak_http = http
        .post(format!("http://{addr}/v1/datasets/export"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&leak_req).expect("serialize"))
        .send()
        .await
        .expect("http leak");
    assert_eq!(leak_http.status(), 403);

    let clean_payload = json!({
        "tenant_id": "acme",
        "formats": ["rlvr", "dpo", "sft"],
        "trace_ids": ["tr-acme-ok"]
    });
    let clean_http = http
        .post(format!("http://{addr}/v1/datasets/export"))
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&clean_payload).expect("serialize"))
        .send()
        .await
        .expect("http clean");
    assert_eq!(clean_http.status(), 200);
    let clean_bytes = clean_http.bytes().await.expect("clean bytes");
    let clean_json: Value = serde_json::from_slice(&clean_bytes).expect("json");
    assert_eq!(clean_json["exported_trajectories"].as_u64(), Some(1));
    assert_eq!(clean_json["record_counts"]["rlvr"].as_u64(), Some(2));
    assert_eq!(clean_json["record_counts"]["dpo"].as_u64(), Some(2));
    assert_eq!(clean_json["record_counts"]["sft"].as_u64(), Some(1));

    srv.abort();
}

#[test]
fn merge_queue_fsm_preserves_downstream_when_upstream_fails_after_out_of_order_suspect_failure() {
    let mut fsm = ForgeMergeQueueFsm::new(
        "acme/shop",
        "main",
        "1111111111111111111111111111111111111111",
        1,
        "tmpl-v1",
    );
    fsm.register_change(mk_node("mr-a", None, "aaaa", ConflictState::Clean))
        .expect("reg a");
    fsm.register_change(mk_node("mr-b", None, "bbbb", ConflictState::Clean))
        .expect("reg b");
    fsm.register_change(mk_node("mr-c", Some("mr-b"), "cccc", ConflictState::Clean))
        .expect("reg c");
    fsm.enqueue("mr-a").expect("enq a");
    fsm.enqueue("mr-b").expect("enq b");
    fsm.enqueue("mr-c").expect("enq c");
    let plans = fsm.plan_speculations();
    assert_eq!(plans.len(), 3);

    // Slot 1 (main+mr-a+mr-b) fails first -> marked SuspectFailed (cannot blame mr-b yet!).
    let r1 = fsm
        .record_speculation_result(
            plans[1].speculation_id,
            false,
            None,
            Some("boom".to_owned()),
        )
        .expect("r1");
    assert_eq!(r1.evicted_changes, Vec::<String>::new());
    fsm.check_invariants().expect("inv");

    // Slot 0 (main+mr-a) now fails -> mr-a is proven culprit!
    // ONLY mr-a is evicted; BOTH mr-b and stacked child mr-c survive in queue!
    let r0 = fsm
        .record_speculation_result(
            plans[0].speculation_id,
            false,
            None,
            Some("boom".to_owned()),
        )
        .expect("r0");
    assert_eq!(r0.evicted_changes, vec!["mr-a".to_owned()]);
    assert_eq!(fsm.queue, vec!["mr-b", "mr-c"]);
    fsm.check_invariants().expect("inv after upstream eviction");

    // Marking mr-b Conflicted mid-queue evicts BOTH mr-b AND its stacked child mr-c fail-closed!
    let evicted_conflict = fsm
        .set_conflict_state("mr-b", ConflictState::Conflicted)
        .expect("set conflict");
    assert_eq!(evicted_conflict, vec!["mr-b".to_owned(), "mr-c".to_owned()]);
    assert_eq!(fsm.queue, Vec::<String>::new());
    fsm.check_invariants()
        .expect("inv after mid-queue conflict");
}
