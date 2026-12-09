//! End-to-end verification of `mabox-git` running unidirectionally over
//! `mabox-storage` (ADR-021):
//! - `MaboxStorageObjectCasStore` over `mabox_storage::FilesystemObjectStore`
//! - O(1) `git_object_index` `Range-GET` point reads (ZERO full-pack WAL replay)
//! - Zero-decompress raw pack entry splicing in `git-upload-pack`
//! - Generational TTL cohort separation (`ephemeral/` vs `long-lived`)
//! - ADR-021 Range-only compaction + safe batch deletion of dead ephemeral packs

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use mabox_git::{
    ATTESTATION_ALGORITHM_ED25519, ATTESTATION_SCHEMA_VERSION, AttestationKind,
    AttestationVerificationError, ChblPackCache, DELTA_MAX_CHAIN_DEPTH, DistillInput,
    ExecutionAttestationPayload, FilesystemObjectStore, GitGateway, GitObject,
    InMemoryObjectCasStore, NvmeCacheDomain, OUTPUT_MANIFEST_PATH, OutputManifest,
    PackCompactionPolicy, PackStore, PackTtlCohort, SharedNvmeCacheBudget,
    SignedExecutionAttestation, SqliteForgeStore, ZERO_OID, apply_git_delta, build_commit_object,
    build_packfile_v2, build_packfile_v2_from_entries, build_tree_hierarchy_from_files,
    encode_base64_standard, encode_git_delta, encode_pkt_line, parse_packfile_v2, push_flush_pkt,
    sha1_digest, sha256_hex, translate_authoritative_manifest, verify_signed_attestation_ed25519,
};
use ring::signature::{Ed25519KeyPair, KeyPair as _};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("mabox-git-{prefix}-{}-{seq}", std::process::id()));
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

fn build_receive_pack_request(
    old_oid: &str,
    new_oid: &str,
    ref_name: &str,
    objs: &[GitObject],
) -> Vec<u8> {
    let mut body = Vec::new();
    let cmd = format!("{old_oid} {new_oid} {ref_name}\0report-status\n");
    body.extend_from_slice(&encode_pkt_line(cmd.as_bytes()).expect("pkt"));
    push_flush_pkt(&mut body);
    let pack = build_packfile_v2(objs).expect("pack");
    body.extend_from_slice(&pack);
    body
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn indexed_range_reads_zero_wal_replay_and_generational_compaction_over_mabox_storage() {
    let tmp = TempDir::new("over-storage");
    let fs_store = Arc::new(FilesystemObjectStore::new_local_fast(tmp.0.join("objects")));
    // Hot cache cap 0 forces every read through `mabox-storage` Range-GET directly!
    let pack_store = PackStore::with_mabox_storage(
        fs_store.clone(),
        "forge-tenant-1",
        Arc::new(ChblPackCache::in_memory(0)),
    );
    let store = SqliteForgeStore::open_in_memory().expect("sqlite");
    let _ = store
        .ensure_repo("acme", "mono", "main", 100)
        .expect("repo");

    // 1. Push commit 1 via Smart HTTP `handle_receive_pack` -> indexes objects in `git_object_index`
    //    with ZERO full-pack reads!
    let cfg_blob = GitObject::blob(b"[env]\nimage = \"local://rootfs\"\n".to_vec());
    let file_a = GitObject::blob(b"pub fn alpha() -> i32 { 1 }\n".to_vec());
    let mut files1 = BTreeMap::new();
    files1.insert(
        ".mabox/git.toml".to_owned(),
        ("100644".to_owned(), cfg_blob.oid()),
    );
    files1.insert("src/a.rs".to_owned(), ("100644".to_owned(), file_a.oid()));
    let (root_tree1, tree_objs1) = build_tree_hierarchy_from_files(&files1);
    let commit1 = build_commit_object(
        &root_tree1.oid_hex(),
        &[],
        "Agent <a@mabox.local> 1700000001 +0000",
        "Agent <a@mabox.local> 1700000001 +0000",
        "commit 1\n",
    );
    let c1_hex = commit1.oid_hex();
    let mut objs1 = vec![cfg_blob.clone(), file_a];
    objs1.extend(tree_objs1);
    objs1.push(commit1);
    let push1 = build_receive_pack_request(ZERO_OID, &c1_hex, "refs/heads/main", &objs1);
    let out1 = GitGateway::handle_receive_pack(&store, &pack_store, "acme", "mono", &push1, 100)
        .await
        .expect("push 1");
    assert!(out1.committed);
    assert_eq!(
        pack_store.full_read_count(),
        0,
        "push 1 must do 0 full GETs"
    );

    // 2. Push commit 2 (adds src/b.rs) -> STILL zero full-pack downloads!
    let file_b = GitObject::blob(b"pub fn beta() -> i32 { 2 }\n".to_vec());
    let mut files2 = files1.clone();
    files2.insert("src/b.rs".to_owned(), ("100644".to_owned(), file_b.oid()));
    let (root_tree2, tree_objs2) = build_tree_hierarchy_from_files(&files2);
    let commit2 = build_commit_object(
        &root_tree2.oid_hex(),
        std::slice::from_ref(&c1_hex),
        "Agent <a@mabox.local> 1700000002 +0000",
        "Agent <a@mabox.local> 1700000002 +0000",
        "commit 2\n",
    );
    let c2_hex = commit2.oid_hex();
    let mut objs2 = vec![file_b];
    objs2.extend(tree_objs2);
    objs2.push(commit2);
    let push2 = build_receive_pack_request(&c1_hex, &c2_hex, "refs/heads/main", &objs2);
    let out2 = GitGateway::handle_receive_pack(&store, &pack_store, "acme", "mono", &push2, 200)
        .await
        .expect("push 2");
    assert!(out2.committed);
    assert_eq!(
        pack_store.full_read_count(),
        0,
        "push 2 must do 0 full-pack WAL downloads"
    );

    // 3. Point file read (`read_commit_files`) MUST read `.mabox/git.toml` via Range-GET ONLY!
    let read_files = GitGateway::read_commit_files(
        &store,
        &pack_store,
        "acme/mono",
        &c2_hex,
        &[".mabox/git.toml".to_owned()],
    )
    .await
    .expect("read_commit_files")
    .expect("commit present");
    assert_eq!(
        read_files.get(".mabox/git.toml").map(String::as_str),
        Some("[env]\nimage = \"local://rootfs\"\n")
    );
    assert_eq!(
        pack_store.full_read_count(),
        0,
        "read_commit_files must NOT download full WAL packs"
    );
    assert!(
        pack_store.range_read_count() > 0,
        "read_commit_files must use indexed Range-GET"
    );

    // 4. Incremental `git-upload-pack` (`want c2`, `have c1`, `done`) MUST do 0 full-pack downloads
    //    and splice raw pack entries verbatim!
    let mut fetch_body = Vec::new();
    fetch_body
        .extend_from_slice(&encode_pkt_line(format!("want {c2_hex}\n").as_bytes()).expect("want"));
    push_flush_pkt(&mut fetch_body);
    fetch_body
        .extend_from_slice(&encode_pkt_line(format!("have {c1_hex}\n").as_bytes()).expect("have"));
    fetch_body.extend_from_slice(&encode_pkt_line(b"done\n").expect("done"));
    let fetch_resp =
        GitGateway::handle_upload_pack(&store, &pack_store, "acme/mono", &fetch_body, &[])
            .await
            .expect("upload-pack");
    assert_eq!(
        pack_store.full_read_count(),
        0,
        "incremental upload-pack must do 0 full-pack downloads"
    );
    let expected_ack = encode_pkt_line(format!("ACK {c1_hex}\n").as_bytes()).expect("ack");
    assert!(fetch_resp.body.starts_with(&expected_ack));
    let fetched = parse_packfile_v2(&fetch_resp.body[expected_ack.len()..], |_| None)
        .expect("parse spliced packfile");
    assert!(fetched.iter().any(|o| o.oid_hex() == c2_hex));
    assert!(
        fetched.iter().all(|o| o.oid_hex() != c1_hex),
        "already-owned c1 must be excluded"
    );

    // Verify ADR-021 BDP telemetry recorded real remote transfers from `mabox-storage`.
    let bdp = pack_store.bdp_snapshot();
    assert!(
        bdp.ttfb_samples > 0 || bdp.bw_samples > 0,
        "BDP telemetry must observe transfers: {bdp:?}"
    );

    // 5. Store a dead unreferenced Agent exploration attempt in `PackTtlCohort::Ephemeral1h`
    //    (lands under `git/packs/ephemeral/<sha256>.pack`), then run ADR-021 Range-Only
    //    compaction to reclaim it cleanly without breaking `main`!
    let dead_blob = GitObject::blob(vec![b'x'; 8192]);
    let dead_pack_bytes = build_packfile_v2(&[dead_blob]).expect("dead pack");
    let dead_meta = GitGateway::store_and_index_pack(
        &store,
        &pack_store,
        "acme/mono",
        &dead_pack_bytes,
        PackTtlCohort::Ephemeral1h,
        false,
    )
    .await
    .expect("store ephemeral pack");
    assert!(
        dead_meta.pack_cas_ref.starts_with("git/packs/ephemeral/"),
        "ephemeral cohort must use isolated lifecycle prefix, got {}",
        dead_meta.pack_cas_ref
    );

    let policy = PackCompactionPolicy {
        max_live_ratio: 0.35,
        min_dead_bytes: 1,
    };
    let report = GitGateway::compact_repo_packs(&store, &pack_store, "acme/mono", &policy, 0)
        .await
        .expect("compact dead ephemeral pack");
    assert!(report.compacted);
    assert_eq!(report.reclaimed_packs, 1);

    // Dead ephemeral pack is physically deleted from `mabox-storage`, while `main` remains readable!
    assert!(
        pack_store.get_pack(&dead_meta.pack_cas_ref).await.is_err(),
        "reclaimed ephemeral pack must be deleted from mabox-storage"
    );
    let after_compact = GitGateway::read_commit_files(
        &store,
        &pack_store,
        "acme/mono",
        &c2_hex,
        &["src/b.rs".to_owned()],
    )
    .await
    .expect("read after compact")
    .expect("commit intact");
    assert_eq!(
        after_compact.get("src/b.rs").map(String::as_str),
        Some("pub fn beta() -> i32 { 2 }\n")
    );
}

#[tokio::test]
async fn in_memory_cas_tracks_zero_full_gets_on_indexed_range_reads() {
    let mem_cas = Arc::new(InMemoryObjectCasStore::new());
    let pack_store = PackStore::new(mem_cas.clone(), Arc::new(ChblPackCache::in_memory(0)));
    let store = SqliteForgeStore::open_in_memory().expect("sqlite");
    let _ = store.ensure_repo("acme", "fast", "main", 1).expect("repo");

    let blob = GitObject::blob(b"hello range\n".to_vec());
    let mut files = BTreeMap::new();
    files.insert("README.md".to_owned(), ("100644".to_owned(), blob.oid()));
    let (tree, trees) = build_tree_hierarchy_from_files(&files);
    let commit = build_commit_object(
        &tree.oid_hex(),
        &[],
        "Agent <a@mabox.local> 1700000001 +0000",
        "Agent <a@mabox.local> 1700000001 +0000",
        "init\n",
    );
    let commit_hex = commit.oid_hex();
    let mut objs = vec![blob];
    objs.extend(trees);
    objs.push(commit);

    let push = build_receive_pack_request(ZERO_OID, &commit_hex, "refs/heads/main", &objs);
    let out = GitGateway::handle_receive_pack(&store, &pack_store, "acme", "fast", &push, 1)
        .await
        .expect("push");
    assert!(out.committed);
    assert_eq!(mem_cas.remote_get_count(), 0);
    assert_eq!(mem_cas.remote_put_count(), 1);

    let read = GitGateway::read_commit_files(
        &store,
        &pack_store,
        "acme/fast",
        &commit_hex,
        &["README.md".to_owned()],
    )
    .await
    .expect("read")
    .expect("commit found");
    assert_eq!(
        read.get("README.md").map(String::as_str),
        Some("hello range\n")
    );
    assert_eq!(
        mem_cas.remote_get_count(),
        0,
        "remote full get_object count must remain strictly 0"
    );
    assert_eq!(
        mem_cas.remote_range_get_count(),
        3,
        "exact 3 Range-GETs: commit + root tree + README.md blob"
    );

    // Full `handle_upload_pack` clone MUST splice the indexed non-delta blob
    // without inflating it first: 1 Range-GET for commit + 1 for tree + 1 for blob = +3!
    let before_fetch_ranges = mem_cas.remote_range_get_count();
    let mut fetch_body = Vec::new();
    fetch_body.extend_from_slice(
        &encode_pkt_line(format!("want {commit_hex}\n").as_bytes()).expect("want"),
    );
    push_flush_pkt(&mut fetch_body);
    fetch_body.extend_from_slice(&encode_pkt_line(b"done\n").expect("done"));
    let resp = GitGateway::handle_upload_pack(&store, &pack_store, "acme/fast", &fetch_body, &[])
        .await
        .expect("upload-pack");
    assert_eq!(mem_cas.remote_get_count(), 0);
    assert_eq!(
        mem_cas.remote_range_get_count() - before_fetch_ranges,
        3,
        "exact 3 Range-GETs (commit + tree + 1 zero-decompress raw blob splice)"
    );
    let nak = encode_pkt_line(b"NAK\n").expect("nak");
    assert!(resp.body.starts_with(&nak));
    let fetched = parse_packfile_v2(&resp.body[nak.len()..], |_| None).expect("parse spliced pack");
    assert_eq!(fetched.len(), 3);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn compaction_preserves_cross_pack_ref_delta_when_dead_base_pack_is_reclaimed() {
    let mem_cas = Arc::new(InMemoryObjectCasStore::new());
    let pack_store = PackStore::new(mem_cas.clone(), Arc::new(ChblPackCache::in_memory(0)));
    let store = SqliteForgeStore::open_in_memory().expect("sqlite");
    let _ = store.ensure_repo("acme", "delta", "main", 1).expect("repo");

    // Pack 1 (ephemeral, later completely unreachable from refs): base blob "hello world\n"
    let base_blob = GitObject::blob(b"hello world\n".to_vec());
    let base_pack = build_packfile_v2(std::slice::from_ref(&base_blob)).expect("base pack");
    let base_meta = GitGateway::store_and_index_pack(
        &store,
        &pack_store,
        "acme/delta",
        &base_pack,
        PackTtlCohort::Ephemeral1h,
        false,
    )
    .await
    .expect("store base pack");

    // Pack 2 (thin pack pushed to `main`): live blob "hello mabox!\n" stored as OBJ_REF_DELTA
    // referencing `base_blob` in Pack 1, plus live tree & commit!
    let target_blob = GitObject::blob(b"hello mabox!\n".to_vec());
    let mut files = BTreeMap::new();
    files.insert(
        "msg.txt".to_owned(),
        ("100644".to_owned(), target_blob.oid()),
    );
    let (tree, _) = build_tree_hierarchy_from_files(&files);
    let commit = build_commit_object(
        &tree.oid_hex(),
        &[],
        "Agent <a@mabox.local> 1700000010 +0000",
        "Agent <a@mabox.local> 1700000010 +0000",
        "thin delta commit\n",
    );
    let commit_hex = commit.oid_hex();

    // Delta: base_size=12 ("hello world\n") -> target_size=13 ("hello mabox!\n")
    let mut delta = vec![12_u8, 13_u8, 0x80 | 0x10, 6, 7];
    delta.extend_from_slice(b"mabox!\n");

    let mut thin_pack = Vec::new();
    thin_pack.extend_from_slice(b"PACK");
    thin_pack.extend_from_slice(&2_u32.to_be_bytes());
    thin_pack.extend_from_slice(&3_u32.to_be_bytes());

    // Entry 1: OBJ_REF_DELTA (type 7) for target_blob
    let dlen = delta.len();
    let low4 = u8::try_from(dlen & 0x0F).expect("4-bit");
    let first = (7_u8 << 4) | low4 | if dlen >= 16 { 0x80 } else { 0 };
    thin_pack.push(first);
    let mut rem = dlen >> 4;
    while rem > 0 {
        let mut b = u8::try_from(rem & 0x7F).expect("7-bit");
        rem >>= 7;
        if rem > 0 {
            b |= 0x80;
        }
        thin_pack.push(b);
    }
    thin_pack.extend_from_slice(&base_blob.oid());
    let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
    enc.write_all(&delta).expect("zlib");
    thin_pack.extend_from_slice(&enc.finish().expect("finish"));

    // Entries 2 & 3: tree + commit (non-delta)
    for obj in [&tree, &commit] {
        let len = obj.data.len();
        let low4 = u8::try_from(len & 0x0F).expect("4-bit");
        let first = (obj.kind.pack_type_code() << 4) | low4 | if len >= 16 { 0x80 } else { 0 };
        thin_pack.push(first);
        let mut rem = len >> 4;
        while rem > 0 {
            let mut b = u8::try_from(rem & 0x7F).expect("7-bit");
            rem >>= 7;
            if rem > 0 {
                b |= 0x80;
            }
            thin_pack.push(b);
        }
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&obj.data).expect("zlib");
        thin_pack.extend_from_slice(&enc.finish().expect("finish"));
    }
    let csum = sha1_digest(&thin_pack);
    thin_pack.extend_from_slice(&csum);

    let mut push = Vec::new();
    let cmd = format!("{ZERO_OID} {commit_hex} refs/heads/main\0report-status\n");
    push.extend_from_slice(&encode_pkt_line(cmd.as_bytes()).expect("pkt"));
    push_flush_pkt(&mut push);
    push.extend_from_slice(&thin_pack);

    let out = GitGateway::handle_receive_pack(&store, &pack_store, "acme", "delta", &push, 10)
        .await
        .expect("thin push");
    assert!(out.committed);
    assert_eq!(
        mem_cas.remote_get_count(),
        0,
        "thin REF_DELTA push must resolve base via Range-GET with 0 full GETs"
    );

    // Compact: Pack 1 has 0 live bytes (`base_blob` is NOT reachable from `main`),
    // while Pack 2 is 100% live (`target_blob` is a REF_DELTA against Pack 1!).
    // Compaction MUST materialize `target_blob` standalone BEFORE deleting Pack 1!
    let policy = PackCompactionPolicy {
        max_live_ratio: 0.35,
        min_dead_bytes: 1,
    };
    let report = GitGateway::compact_repo_packs(&store, &pack_store, "acme/delta", &policy, 0)
        .await
        .expect("compact with cross-pack delta");
    assert!(report.compacted);
    assert_eq!(report.reclaimed_packs, 1);
    assert!(
        pack_store.get_pack(&base_meta.pack_cas_ref).await.is_err(),
        "dead base pack must be reclaimed"
    );
    let idx = store
        .get_git_object_index("acme/delta", &target_blob.oid_hex())
        .expect("index")
        .expect("target blob still indexed");
    assert!(
        idx.delta_base_oid.is_none(),
        "dependent delta must be atomically rewritten standalone before deleting base pack"
    );

    let read = GitGateway::read_commit_files(
        &store,
        &pack_store,
        "acme/delta",
        &commit_hex,
        &["msg.txt".to_owned()],
    )
    .await
    .expect("read after base pack deletion")
    .expect("commit intact");
    assert_eq!(
        read.get("msg.txt").map(String::as_str),
        Some("hello mabox!\n")
    );
}

fn synthetic_high_entropy_source(lines: usize, version: usize) -> String {
    // Deterministic high-entropy ASCII source lines so plain zlib cannot dedup
    // across versions, isolating true cross-version Git delta compression gains.
    let mut out = String::with_capacity(lines * 64);
    let mut state: u64 = 0x1234_5678_9abc_def0;
    for line_idx in 0..lines {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let tok1 = state;
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let tok2 = state;
        if line_idx == (version * 37) % lines {
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "pub const PATCHED_VERSION_{version}: u64 = 0x{tok1:016x};"
            );
        } else {
            use std::fmt::Write as _;
            let _ = writeln!(
                out,
                "pub const K_{line_idx:04}: u128 = 0x{tok1:016x}_{tok2:016x};"
            );
        }
    }
    out
}

#[test]
fn git_delta_encoder_roundtrips_edge_cases_and_compresses_multi_64k_copies() {
    // 1. Empty target / empty base
    let base_small = b"hello world\n";
    let d_empty = encode_git_delta(base_small, b"");
    assert_eq!(apply_git_delta(base_small, &d_empty).expect("apply"), b"");
    let d_from_empty = encode_git_delta(b"", base_small);
    assert_eq!(
        apply_git_delta(b"", &d_from_empty).expect("apply"),
        base_small
    );

    // 2. Identical 130 KiB payload -> exercises multiple 0x10000 copy instructions
    let big = synthetic_high_entropy_source(2200, 0).into_bytes();
    assert!(big.len() > 130_000);
    let d_same = encode_git_delta(&big, &big);
    assert!(
        d_same.len() < 32,
        "identical >130 KiB delta must be tiny, got {} bytes",
        d_same.len()
    );
    assert_eq!(apply_git_delta(&big, &d_same).expect("apply same"), big);

    // 3. Prepend + mid-edit + append + delete
    let mut edited = b"// prepended header\n".to_vec();
    edited.extend_from_slice(&big[..40_000]);
    edited.extend_from_slice(b"/* inserted mid-block */\n");
    edited.extend_from_slice(&big[40_500..]);
    edited.extend_from_slice(b"// trailing footer\n");
    let d_edit = encode_git_delta(&big, &edited);
    assert!(
        d_edit.len() < 256,
        "single-edit delta over 130 KiB file should be < 256 B, got {}",
        d_edit.len()
    );
    assert_eq!(apply_git_delta(&big, &d_edit).expect("apply edit"), edited);

    // 4. Completely unrelated binary payloads roundtrip bit-exact
    let a: Vec<u8> = (0..5000_usize)
        .map(|i| u8::try_from((i * 73) & 0xFF).unwrap_or(0))
        .collect();
    let b: Vec<u8> = (0..5000_usize)
        .map(|i| u8::try_from(((i * 197) ^ 0x5A) & 0xFF).unwrap_or(0))
        .collect();
    let d_rand = encode_git_delta(&a, &b);
    assert_eq!(apply_git_delta(&a, &d_rand).expect("apply rand"), b);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn write_time_path_aware_ref_delta_caps_gop_depth_and_cuts_storage_sharply() {
    let mem_cas = Arc::new(InMemoryObjectCasStore::new());
    let pack_store = PackStore::new(mem_cas.clone(), Arc::new(ChblPackCache::in_memory(0)));
    let store = SqliteForgeStore::open_in_memory().expect("sqlite");
    let _ = store.ensure_repo("acme", "gop", "main", 1).expect("repo");

    let mut base_cache: BTreeMap<[u8; 20], GitObject> = BTreeMap::new();
    let mut prev_commit_hex: Option<String> = None;
    let mut prev_blob_oid: Option<[u8; 20]> = None;
    let mut commits: Vec<(String, String)> = Vec::new();
    let mut total_delta_pack_bytes = 0_usize;
    let mut total_standalone_pack_bytes = 0_usize;
    let mut max_observed_depth = 0_usize;
    let mut keyframe_resets = 0_usize;

    for version in 0..20_usize {
        let content = synthetic_high_entropy_source(1100, version);
        let blob = GitObject::blob(content.as_bytes().to_vec());
        let blob_oid = blob.oid();
        let mut files = BTreeMap::new();
        files.insert("src/big.rs".to_owned(), ("100644".to_owned(), blob_oid));
        let (root_tree, tree_objs) = build_tree_hierarchy_from_files(&files);
        let parents: Vec<String> = prev_commit_hex.iter().cloned().collect();
        let commit = build_commit_object(
            &root_tree.oid_hex(),
            &parents,
            "Agent <a@mabox.local> 1700000100 +0000",
            "Agent <a@mabox.local> 1700000100 +0000",
            &format!("v{version}\n"),
        );
        let commit_hex = commit.oid_hex();

        let mut other = tree_objs;
        other.push(commit);

        // Baseline: standalone pack size without path-aware REF_DELTA
        let mut standalone_objs = vec![blob.clone()];
        standalone_objs.extend(other.clone());
        total_standalone_pack_bytes += build_packfile_v2(&standalone_objs)
            .expect("standalone pack")
            .len();

        // Write-time path-aware REF_DELTA with GOP depth cap (<= 8)
        let entries = GitGateway::build_path_aware_pack_entries(
            &store,
            &pack_store,
            "acme/gop",
            &[(blob.clone(), prev_blob_oid)],
            &other,
            &mut base_cache,
        )
        .await
        .expect("build path-aware entries");
        let pack_bytes = build_packfile_v2_from_entries(&entries).expect("build delta pack");
        total_delta_pack_bytes += pack_bytes.len();

        let meta = GitGateway::store_and_index_pack_with_bases(
            &store,
            &pack_store,
            "acme/gop",
            &pack_bytes,
            PackTtlCohort::LongLived,
            false,
            &mut base_cache,
        )
        .await
        .expect("store delta pack");
        let _ = store
            .cas_update_git_ref(
                "acme/gop",
                "refs/heads/main",
                prev_commit_hex.as_deref(),
                &commit_hex,
                &meta.pack_cas_ref,
                u64::try_from(version + 1).unwrap_or(1),
            )
            .expect("cas main");

        let depth = GitGateway::delta_chain_depth(&store, "acme/gop", &blob_oid).expect("depth");
        assert!(
            depth <= DELTA_MAX_CHAIN_DEPTH,
            "delta depth {depth} exceeded cap {DELTA_MAX_CHAIN_DEPTH} at version {version}"
        );
        max_observed_depth = max_observed_depth.max(depth);
        if version > 0 && depth == 0 {
            keyframe_resets += 1;
        }

        prev_commit_hex = Some(commit_hex.clone());
        prev_blob_oid = Some(blob_oid);
        commits.push((commit_hex, content));
    }

    assert_eq!(
        max_observed_depth, DELTA_MAX_CHAIN_DEPTH,
        "should reach exact GOP cap {DELTA_MAX_CHAIN_DEPTH}"
    );
    assert!(
        keyframe_resets >= 2,
        "20 versions with depth cap 8 must insert >= 2 I-frame keyframe resets, got {keyframe_resets}"
    );
    assert!(
        total_delta_pack_bytes * 4 < total_standalone_pack_bytes,
        "write-time REF_DELTA packs ({total_delta_pack_bytes} B) must be >4x smaller than standalone ({total_standalone_pack_bytes} B)"
    );
    assert_eq!(
        mem_cas.remote_get_count(),
        0,
        "write-time REF_DELTA pipeline must do 0 full-pack GETs"
    );

    // Every single historical version must read back bit-identically via Range-GET!
    for (commit_hex, expected) in &commits {
        let got = GitGateway::read_commit_files(
            &store,
            &pack_store,
            "acme/gop",
            commit_hex,
            &["src/big.rs".to_owned()],
        )
        .await
        .expect("read commit")
        .expect("commit found");
        assert_eq!(got.get("src/big.rs"), Some(expected));
    }
    assert_eq!(mem_cas.remote_get_count(), 0);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn compaction_path_bucketed_ofs_delta_recompresses_history_and_passes_real_git_verify() {
    let tmp = TempDir::new("ofs-delta-compact");
    let fs_store = Arc::new(FilesystemObjectStore::new_local_fast(tmp.0.join("objects")));
    let pack_store = PackStore::with_mabox_storage(
        fs_store,
        "tenant-delta",
        Arc::new(ChblPackCache::in_memory(0)),
    );
    let store = SqliteForgeStore::open_in_memory().expect("sqlite");
    let _ = store.ensure_repo("acme", "hist", "main", 1).expect("repo");

    let readme = GitObject::blob(b"# History Test\n".to_vec());
    let mut prev_commit_hex = ZERO_OID.to_owned();
    let mut commits: Vec<(String, String)> = Vec::new();
    let mut uncompacted_pack_bytes = 0_usize;

    for version in 0..12_usize {
        let content = synthetic_high_entropy_source(1100, version);
        let big_blob = GitObject::blob(content.as_bytes().to_vec());
        let mut files = BTreeMap::new();
        files.insert("README.md".to_owned(), ("100644".to_owned(), readme.oid()));
        files.insert(
            "src/large_engine.rs".to_owned(),
            ("100644".to_owned(), big_blob.oid()),
        );
        let (root_tree, tree_objs) = build_tree_hierarchy_from_files(&files);
        let parents: Vec<String> = if prev_commit_hex == ZERO_OID {
            Vec::new()
        } else {
            vec![prev_commit_hex.clone()]
        };
        let commit = build_commit_object(
            &root_tree.oid_hex(),
            &parents,
            "Agent <a@mabox.local> 1700000200 +0000",
            "Agent <a@mabox.local> 1700000200 +0000",
            &format!("commit {version}\n"),
        );
        let commit_hex = commit.oid_hex();

        let mut objs = if version == 0 {
            vec![readme.clone(), big_blob]
        } else {
            vec![big_blob]
        };
        objs.extend(tree_objs);
        objs.push(commit);

        let raw_pack = build_packfile_v2(&objs).expect("raw pack");
        uncompacted_pack_bytes += raw_pack.len();
        let push =
            build_receive_pack_request(&prev_commit_hex, &commit_hex, "refs/heads/main", &objs);
        let out = GitGateway::handle_receive_pack(
            &store,
            &pack_store,
            "acme",
            "hist",
            &push,
            u64::try_from(version + 1).unwrap_or(1),
        )
        .await
        .expect("push");
        assert!(out.committed);

        prev_commit_hex = commit_hex.clone();
        commits.push((commit_hex, content));
    }

    // Coalesce all 12 standalone packs into 1 compacted `LongLived` pack with
    // same-path `OBJ_OFS_DELTA` re-compression (depth cap <= 8)!
    let policy = PackCompactionPolicy::default();
    let report = GitGateway::compact_repo_packs(&store, &pack_store, "acme/hist", &policy, 2)
        .await
        .expect("compact");
    assert!(report.compacted);
    assert_eq!(report.reclaimed_packs, 12);
    assert!(
        report.delta_compressed_objects >= 10,
        "12 versions of src/large_engine.rs with GOP cap 8 must yield >= 10 OFS_DELTA entries, got {}",
        report.delta_compressed_objects
    );
    assert!(
        report.spliced_raw_objects >= 1,
        "single-version README.md & trees must stay zero-decompress raw-spliced"
    );

    let new_pack_ref = report.new_pack_cas_ref.expect("compacted pack ref");
    let compacted_pack = pack_store
        .get_pack(&new_pack_ref)
        .await
        .expect("load compacted pack");
    assert!(
        compacted_pack.len() * 3 < uncompacted_pack_bytes,
        "compacted OFS_DELTA pack ({} B) must be >3x smaller than 12 standalone packs ({uncompacted_pack_bytes} B)",
        compacted_pack.len()
    );

    // Every indexed object respects bounded delta depth <= 8!
    for entry in store
        .list_git_object_index("acme/hist")
        .expect("list index")
    {
        let oid = mabox_git::parse_oid_hex(&entry.oid).expect("oid");
        let depth = GitGateway::delta_chain_depth(&store, "acme/hist", &oid).expect("depth");
        assert!(depth <= DELTA_MAX_CHAIN_DEPTH);
    }

    // All 12 historical commits read back bit-identically via Range-GET!
    let full_before = pack_store.full_read_count();
    for (commit_hex, expected) in &commits {
        let got = GitGateway::read_commit_files(
            &store,
            &pack_store,
            "acme/hist",
            commit_hex,
            &["src/large_engine.rs".to_owned(), "README.md".to_owned()],
        )
        .await
        .expect("read compacted history")
        .expect("commit present");
        assert_eq!(got.get("src/large_engine.rs"), Some(expected));
        assert_eq!(
            got.get("README.md").map(String::as_str),
            Some("# History Test\n")
        );
    }
    assert_eq!(
        pack_store.full_read_count(),
        full_before,
        "reading all 12 OFS_DELTA historical versions must do 0 full-pack GETs"
    );

    // Real native `git` verification: feed our compacted `OBJ_OFS_DELTA` packfile
    // straight into `git init --bare` + `git index-pack --stdin --strict` + `git fsck --full`!
    let bare_dir = tmp.0.join("verify.git");
    let init = Command::new("git")
        .args(["init", "--bare", bare_dir.to_str().expect("utf8 path")])
        .output()
        .expect("run git init");
    assert!(init.status.success(), "git init failed: {init:?}");

    let mut index_pack = Command::new("git")
        .current_dir(&bare_dir)
        .args([
            "index-pack",
            "--stdin",
            "--strict",
            "objects/pack/compacted.pack",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn git index-pack");
    index_pack
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(&compacted_pack)
        .expect("write pack to git");
    let idx_out = index_pack.wait_with_output().expect("wait git index-pack");
    assert!(
        idx_out.status.success(),
        "real `git index-pack --strict` rejected our OFS_DELTA packfile!\nstderr: {}",
        String::from_utf8_lossy(&idx_out.stderr)
    );

    let fsck = Command::new("git")
        .current_dir(&bare_dir)
        .args(["fsck", "--full", "--strict"])
        .output()
        .expect("run git fsck");
    assert!(
        fsck.status.success(),
        "real `git fsck --full --strict` failed!\nstderr: {}",
        String::from_utf8_lossy(&fsck.stderr)
    );
}

#[test]
fn reused_mabox_core_promote_manifest_is_ssot_and_fails_closed() {
    // Compile-time proof that `mabox_git::OutputManifest` IS `mabox_core::OutputManifest`.
    let assert_same_type = |m: mabox_core::OutputManifest| -> OutputManifest { m };

    let mut input = DistillInput::default();
    input.files.insert(
        OUTPUT_MANIFEST_PATH.to_owned(),
        r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"worker.mjs","routes":[{"prefix":"/","target":"entry"}]}"#
            .to_owned(),
    );
    let res = translate_authoritative_manifest(&input).expect("valid tier-1 manifest");
    let canonical = assert_same_type(res.manifest);
    assert_eq!(canonical.entry, "worker.mjs");

    // Duplicate JSON keys & unsafe `.env` / bad extension must be rejected by `mabox-core::promote`.
    let mut bad = DistillInput::default();
    bad.files.insert(
        OUTPUT_MANIFEST_PATH.to_owned(),
        r#"{"version":1,"runtime":"workerd","bundle_root":".env","entry":"worker.js"}"#.to_owned(),
    );
    assert!(translate_authoritative_manifest(&bad).is_err());

    let mut bad_ext = DistillInput::default();
    bad_ext.files.insert(
        OUTPUT_MANIFEST_PATH.to_owned(),
        r#"{"version":1,"runtime":"workerd","bundle_root":"dist","entry":"worker.py"}"#.to_owned(),
    );
    assert!(translate_authoritative_manifest(&bad_ext).is_err());
}

#[test]
fn reused_mabox_protocol_ed25519_attestation_verifies_and_catches_tampering() {
    let kp = Ed25519KeyPair::from_seed_unchecked(&[7_u8; 32]).expect("ed25519 keypair");
    let pub_bytes = kp.public_key().as_ref();

    let payload = ExecutionAttestationPayload {
        schema_version: ATTESTATION_SCHEMA_VERSION,
        kind: AttestationKind::Exec,
        tenant: "acme".to_owned(),
        sandbox_id: "sb-verify-1".to_owned(),
        node_id: "node-local".to_owned(),
        isolation_class: "l3_micro_vm".to_owned(),
        template_digest: Some("sha256:aaaa".to_owned()),
        harness_digest: Some("sha256:bbbb".to_owned()),
        input_checkpoint_id: Some("cp-0".to_owned()),
        output_checkpoint_id: Some("cp-1".to_owned()),
        command_digest: Some("sha256:cccc".to_owned()),
        exit_code: Some(0),
        oom_killed: false,
        egress_hosts_observed: vec!["api.github.com".to_owned()],
        started_at_unix_ms: 1_700_000_000_000,
        finished_at_unix_ms: 1_700_000_000_120,
    };
    let canonical = payload.canonical_json_bytes().expect("canonical json");
    let sig = kp.sign(&canonical);
    let envelope = SignedExecutionAttestation {
        key_id: "ed25519-k1".to_owned(),
        algorithm: ATTESTATION_ALGORITHM_ED25519.to_owned(),
        payload,
        payload_sha256: sha256_hex(&canonical),
        signature_base64: encode_base64_standard(sig.as_ref()),
    };

    verify_signed_attestation_ed25519(&envelope, pub_bytes).expect("valid signature passes");

    // 1. Tampering `exit_code` triggers PayloadHashMismatch fail-closed.
    let mut tampered_payload = envelope.clone();
    tampered_payload.payload.exit_code = Some(1);
    assert!(matches!(
        verify_signed_attestation_ed25519(&tampered_payload, pub_bytes),
        Err(AttestationVerificationError::PayloadHashMismatch { .. })
    ));

    // 2. Tampering signature triggers InvalidSignature fail-closed.
    let mut tampered_sig = envelope.clone();
    let mut bad_sig_bytes = sig.as_ref().to_vec();
    bad_sig_bytes[0] ^= 0xFF;
    tampered_sig.signature_base64 = encode_base64_standard(&bad_sig_bytes);
    assert_eq!(
        verify_signed_attestation_ed25519(&tampered_sig, pub_bytes),
        Err(AttestationVerificationError::InvalidSignature)
    );

    // 3. Wrong public key triggers InvalidSignature fail-closed.
    let other_kp = Ed25519KeyPair::from_seed_unchecked(&[9_u8; 32]).expect("other keypair");
    assert_eq!(
        verify_signed_attestation_ed25519(&envelope, other_kp.public_key().as_ref()),
        Err(AttestationVerificationError::InvalidSignature)
    );
}

#[test]
fn reused_mabox_core_tinylfu_protects_hot_packs_from_cold_scan_and_coordinates_hrw_budget() {
    let budget = Arc::new(SharedNvmeCacheBudget::new(1024));
    let cache = ChblPackCache::in_memory(600).with_shared_nvme_budget(budget.clone());

    let hot_key = format!("git/packs/{}.pack", "a".repeat(64));
    let cold_key = format!("git/packs/{}.pack", "b".repeat(64));
    let hot_bytes = vec![1_u8; 500];
    let cold_bytes = vec![2_u8; 500];

    // Admit hot pack and access it 5 times -> high FrequencySketch score (>= 3).
    assert!(cache.put(&hot_key, &hot_bytes).expect("put hot"));
    for _ in 0..5 {
        assert_eq!(
            cache.get(&hot_key).expect("get hot"),
            Some(hot_bytes.clone())
        );
    }
    assert_eq!(budget.domain_used_bytes(NvmeCacheDomain::LayerStore), 500);

    // Cold scan misses once (freq == 1) and tries to enter cache -> W-TinyLFU REJECTS it,
    // protecting the hot pack with ZERO evictions!
    assert_eq!(cache.get(&cold_key).expect("cold miss"), None);
    assert!(
        !cache.put(&cold_key, &cold_bytes).expect("cold rejected"),
        "cold 1-hit scan must not evict hot pack"
    );
    assert!(cache.contains(&hot_key));
    assert!(!cache.contains(&cold_key));
    let stats = cache.stats();
    assert_eq!(stats.evictions, 0);
    assert_eq!(stats.rejected_admissions, 1);

    // SharedNvmeCacheBudget eviction callback reclaims cleanly down to 0 B.
    assert_eq!(cache.evict_bytes(500), 0);
    assert_eq!(budget.domain_used_bytes(NvmeCacheDomain::LayerStore), 0);

    // Rendezvous Hashing (HRW) via `mabox_core::cache::rank_cache_nodes_hrw` is deterministic
    // and stable across node additions.
    let nodes3: Vec<String> = (0..3).map(|i| format!("gw-{i}")).collect();
    let nodes4: Vec<String> = (0..4).map(|i| format!("gw-{i}")).collect();
    let mut moved = 0_usize;
    for i in 0..100 {
        let repo = format!("acme/repo-{i}");
        let top3 = ChblPackCache::rank_nodes_for_repo(&repo, &nodes3)[0];
        let top4 = ChblPackCache::rank_nodes_for_repo(&repo, &nodes4)[0];
        if top3 != top4 {
            moved += 1;
        }
    }
    assert!(
        moved < 45,
        "HRW adding 4th node should move ~25% of repos (not ~75% like mod-hash), moved {moved}/100"
    );
}
