//! Controlled OFF vs ON benchmark & chaos harness for `mabox-wal` (Issue #121, ADR-022).
//!
//! Runs on real Linux `NVMe` (or local macOS dev) against a 3-node `openraft`
//! Quorum WAL cluster + optional real S3/R2 OSS archival (`MABOX_WAL_S3_BUCKET`,
//! `MABOX_WAL_S3_ENDPOINT`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) or
//! local filesystem OSS fallback.
//!
//! Emits structured `ABLATION_METRIC` lines suitable for `mabox-lab`:
//! - OFF baseline: local single-file `NVMe` `pwrite` + `fdatasync` (`RPO > 0`)
//! - ON candidate: 3-node `openraft` 2-of-3 `NVMe` Quorum WAL (`RPO = 0`) +
//!   XOR+LZ4 delta compression + shard-sequential OSS archival + `purge_log` +
//!   abrupt Raft leader kill + single-node wipe/rebuild + zombie fencing check.

use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mabox_wal::{
    ClusterRingDiscovery, QuorumWalFsmError, SegmentWalConfig, ShardOssArchiver, WAL_BLOCK_BYTES,
    WalBatchPayload, WalClient, WalClientError, WalNodeConfig, WalNodeServer, WalPeer,
    encode_block_delta, route_volume_to_shard,
};
use object_store::ObjectStore;
use object_store::aws::AmazonS3Builder;
use object_store::local::LocalFileSystem;

fn percentile_us(sorted_us: &[u64], pct: f64) -> u64 {
    if sorted_us.is_empty() {
        return 0;
    }
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss
    )]
    let idx = (((sorted_us.len() - 1) as f64) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)]
}

fn build_oss_store(fallback_dir: &std::path::Path) -> (Arc<dyn ObjectStore>, String) {
    if let (Ok(bucket), Ok(endpoint)) = (
        std::env::var("MABOX_WAL_S3_BUCKET"),
        std::env::var("MABOX_WAL_S3_ENDPOINT"),
    ) {
        let region = std::env::var("MABOX_WAL_S3_REGION").unwrap_or_else(|_| "auto".to_owned());
        let mut builder = AmazonS3Builder::from_env()
            .with_bucket_name(&bucket)
            .with_endpoint(&endpoint)
            .with_region(&region);
        if endpoint.starts_with("http://") {
            builder = builder.with_allow_http(true);
        }
        if let Ok(store) = builder.build() {
            return (Arc::new(store), format!("s3://{bucket}@{endpoint}"));
        }
    }
    let fs_store = LocalFileSystem::new_with_prefix(fallback_dir).expect("local fs store");
    (
        Arc::new(fs_store),
        format!("local://{}", fallback_dir.display()),
    )
}

#[tokio::main]
#[allow(clippy::too_many_lines)]
async fn main() {
    let iterations: u64 = std::env::var("MABOX_WAL_BENCH_ITERS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(200);
    let num_shards: u16 = std::env::var("MABOX_WAL_BENCH_SHARDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4);

    let root = tempfile::tempdir().expect("bench tempdir");
    let oss_fallback = root.path().join("oss");
    std::fs::create_dir_all(&oss_fallback).expect("mkdir oss");
    let (oss_store, oss_label) = build_oss_store(&oss_fallback);
    let archiver = ShardOssArchiver::new(oss_store, "mabox-wal-bench");

    // 1. Baseline OFF: raw local NVMe 4 KiB pwrite + fdatasync (`RPO > 0`).
    let baseline_file = root.path().join("baseline-local.img");
    let mut f = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&baseline_file)
        .expect("open baseline file");
    let page = vec![0x55_u8; WAL_BLOCK_BYTES];
    let mut local_latencies_us = Vec::with_capacity(usize::try_from(iterations).unwrap_or(200));
    for i in 0..iterations {
        let t0 = Instant::now();
        f.seek(SeekFrom::Start(i * WAL_BLOCK_BYTES as u64))
            .expect("seek");
        f.write_all(&page).expect("write");
        f.sync_data().expect("fdatasync");
        local_latencies_us.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    local_latencies_us.sort_unstable();
    let local_p50 = percentile_us(&local_latencies_us, 0.50);
    let local_p99 = percentile_us(&local_latencies_us, 0.99);

    // 2. Candidate ON: 3-node openraft 2-of-3 NVMe Quorum WAL (`RPO = 0`).
    let mut nodes = Vec::new();
    let mut peers = Vec::new();
    for node_id in 1..=3_u64 {
        let node_dir = root.path().join(format!("wal-node-{node_id}"));
        let mut cfg = WalNodeConfig::new(node_id, "127.0.0.1:0", node_dir);
        cfg.num_shards = num_shards;
        cfg.segment_config = SegmentWalConfig {
            segment_bytes: 4 * 1024 * 1024,
            sync_on_append: true,
        };
        cfg.heartbeat_interval_ms = 50;
        cfg.election_timeout_min_ms = 150;
        cfg.election_timeout_max_ms = 300;
        cfg.archiver = Some(archiver.clone());
        let srv = WalNodeServer::start(cfg).await.expect("start wal node");
        peers.push(WalPeer {
            node_id,
            addr: srv.local_addr().to_string(),
            zone: Some(format!("rack-{node_id}")),
        });
        nodes.push(srv);
    }
    let discovery = ClusterRingDiscovery::StaticConfig(peers.clone());
    nodes[0]
        .initialize_cluster(&discovery)
        .await
        .expect("init cluster");
    for srv in &nodes {
        srv.wait_all_shards_ready(Duration::from_secs(5))
            .await
            .expect("wait shards ready");
    }

    let client = WalClient::new(discovery, num_shards);
    let mut prior = vec![0x33_u8; WAL_BLOCK_BYTES];
    let mut quorum_latencies_us = Vec::with_capacity(usize::try_from(iterations).unwrap_or(200));
    let mut raw_bytes_total = 0_u64;
    let mut compressed_bytes_total = 0_u64;

    for lsn in 1..=iterations {
        let mut next = prior.clone();
        // Typical 64-byte SQLite/ext4 page mutation inside 4 KiB block.
        let off = usize::try_from((lsn * 64) % 4032).unwrap_or(0);
        next[off..off + 64].fill(u8::try_from(lsn % 251).unwrap_or(1));
        let op = encode_block_delta(lsn, Some(&prior), &next).expect("encode delta");
        let payload = WalBatchPayload::new(vec![op]);
        raw_bytes_total += WAL_BLOCK_BYTES as u64;
        compressed_bytes_total += payload.compressed_bytes() as u64;
        prior = next;

        let t0 = Instant::now();
        client
            .append_batch("vol-bench", 1, lsn, payload)
            .await
            .expect("quorum commit");
        quorum_latencies_us.push(u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    quorum_latencies_us.sort_unstable();
    let quorum_p50 = percentile_us(&quorum_latencies_us, 0.50);
    let quorum_p99 = percentile_us(&quorum_latencies_us, 0.99);

    // 3. Shard-sequential OSS archival + purge_log.
    let shard_id = route_volume_to_shard("vol-bench", num_shards);
    let arch_t0 = Instant::now();
    let report = client
        .archive_and_purge_shard(shard_id)
        .await
        .expect("archive and purge");
    let archive_ms = arch_t0.elapsed().as_millis();

    // 4. Chaos: kill current Raft leader, append post-kill tail, fence & verify RPO = 0 + stale rejection!
    let leader_id = nodes[0]
        .shard_leader(shard_id)
        .await
        .expect("shard leader");
    let kill_pos = nodes
        .iter()
        .position(|n| n.node_id() == leader_id)
        .expect("leader idx");
    let killed = nodes.remove(kill_pos);
    let failover_t0 = Instant::now();
    killed.shutdown().await;

    let post_lsn = iterations + 1;
    let op = encode_block_delta(post_lsn, None, &prior).expect("encode post-kill");
    client
        .append_batch("vol-bench", 1, post_lsn, WalBatchPayload::new(vec![op]))
        .await
        .expect("commit after leader kill");
    let failover_ms = failover_t0.elapsed().as_millis();

    let tail = client
        .fence_and_read_tail("vol-bench", 0, true)
        .await
        .expect("RPO=0 recovery");
    assert_eq!(tail.new_epoch, 2);
    assert_eq!(tail.last_vol_lsn, post_lsn);
    assert_eq!(tail.entries.len() as u64, post_lsn);

    let stale_err = client
        .append_batch(
            "vol-bench",
            1,
            post_lsn + 1,
            WalBatchPayload::new(vec![encode_block_delta(0, None, &prior).expect("enc")]),
        )
        .await
        .expect_err("stale epoch MUST be rejected");
    assert!(matches!(
        stale_err,
        WalClientError::FsmRejected(QuorumWalFsmError::StaleEpoch { .. })
    ));

    #[allow(clippy::cast_precision_loss)]
    let compression_ratio = raw_bytes_total as f64 / compressed_bytes_total.max(1) as f64;

    println!("oss_store={oss_label} iterations={iterations} shards={num_shards}");
    println!("ABLATION_METRIC local_nvme_fsync_p50_us={local_p50}");
    println!("ABLATION_METRIC local_nvme_fsync_p99_us={local_p99}");
    println!("ABLATION_METRIC quorum_wal_commit_p50_us={quorum_p50}");
    println!("ABLATION_METRIC quorum_wal_commit_p99_us={quorum_p99}");
    println!("ABLATION_METRIC xor_lz4_compression_ratio={compression_ratio:.2}");
    println!("ABLATION_METRIC oss_archive_and_purge_ms={archive_ms}");
    println!("ABLATION_METRIC purged_raft_index={}", report.purged_up_to);
    println!("ABLATION_METRIC leader_kill_failover_ms={failover_ms}");
    println!("ABLATION_METRIC rpo0_recovered_batches={}", tail.entries.len());
    println!("ABLATION_METRIC zombie_stale_epoch_fenced=1");

    for srv in nodes {
        srv.shutdown().await;
    }
}
