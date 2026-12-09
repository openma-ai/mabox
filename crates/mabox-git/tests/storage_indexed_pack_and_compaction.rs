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
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use flate2::Compression;
use flate2::write::ZlibEncoder;
use mabox_git::{
    ChblPackCache, FilesystemObjectStore, GitGateway, GitObject, InMemoryObjectCasStore,
    PackCompactionPolicy, PackStore, PackTtlCohort, SqliteForgeStore, ZERO_OID,
    build_commit_object, build_packfile_v2, build_tree_hierarchy_from_files, encode_pkt_line,
    parse_packfile_v2, push_flush_pkt, sha1_digest,
};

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
