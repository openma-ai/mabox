//! End-to-end 3-node `openraft` `NVMe` Quorum WAL integration & chaos suite
//! (Issue #121, ADR-022, `INV-S19`, `INV-L6`).
//!
//! Verifies on real loopback TCP + real preallocated `fdatasync` WAL segments +
//! real `LocalFileSystem` OSS store:
//! 1. 3-node 2-of-3 Quorum commits, XOR+LZ4 delta compression, and shard-sequential
//!    OSS archival + `openraft::purge_log`.
//! 2. In-Raft per-volume epoch fencing (`FenceVolume(E+1)`), stale-epoch zombie
//!    rejection (`ErrStaleEpoch`), LSN gap rejection (`ErrLsnGap`), and idempotent
//!    duplicate retry (`AlreadyApplied`).
//! 3. Abrupt Raft leader kill, automatic re-election on 2-of-3 quorum, complete
//!    single-node `NVMe` wipe & snapshot rebuild, and second leader kill (`RPO = 0`).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mabox_wal::{
    BlockDeltaOp, ClusterRingDiscovery, JepsenHistoryRecorder, QuorumWalFsmError, SegmentWalConfig,
    ShardOssArchiver, WAL_BLOCK_BYTES, WalAppendOutcome, WalBatchPayload, WalClient,
    WalClientError, WalNodeConfig, WalNodeServer, WalPeer, WalTraceRecorder, apply_block_delta,
    encode_block_delta, route_volume_to_shard,
};
use object_store::local::LocalFileSystem;
use openraft::BasicNode;
use tempfile::TempDir;

struct ThreeNodeCluster {
    _dirs: Vec<TempDir>,
    _oss_dir: TempDir,
    archiver: ShardOssArchiver,
    peers: Vec<WalPeer>,
    nodes: BTreeMap<u64, WalNodeServer>,
    node_dirs: BTreeMap<u64, std::path::PathBuf>,
    num_shards: u16,
    trace: WalTraceRecorder,
}

impl ThreeNodeCluster {
    async fn start(num_shards: u16) -> Self {
        let oss_dir = tempfile::tempdir().expect("oss tempdir");
        let oss_store =
            Arc::new(LocalFileSystem::new_with_prefix(oss_dir.path()).expect("local oss"));
        let archiver = ShardOssArchiver::new(oss_store, "wal-e2e");
        let trace = WalTraceRecorder::in_memory();

        let mut dirs = Vec::new();
        let mut nodes = BTreeMap::new();
        let mut peers = Vec::new();
        let mut node_dirs = BTreeMap::new();

        for node_id in 1..=3_u64 {
            let dir = tempfile::tempdir().expect("node tempdir");
            let data_dir = dir.path().to_path_buf();
            let mut cfg = WalNodeConfig::new(node_id, "127.0.0.1:0", data_dir.clone());
            cfg.num_shards = num_shards;
            cfg.segment_config = SegmentWalConfig {
                segment_bytes: 256 * 1024,
                sync_on_append: true,
            };
            cfg.heartbeat_interval_ms = 40;
            cfg.election_timeout_min_ms = 120;
            cfg.election_timeout_max_ms = 240;
            cfg.archiver = Some(archiver.clone());
            cfg.trace_recorder = Some(trace.clone());

            let server = WalNodeServer::start(cfg).await.expect("start wal node");
            let addr = server.local_addr().to_string();
            peers.push(WalPeer {
                node_id,
                addr,
                zone: Some(format!("rack-{node_id}")),
            });
            node_dirs.insert(node_id, data_dir);
            nodes.insert(node_id, server);
            dirs.push(dir);
        }

        let discovery = ClusterRingDiscovery::StaticConfig(peers.clone());
        nodes
            .get(&1)
            .expect("node 1")
            .initialize_cluster(&discovery)
            .await
            .expect("initialize 3-node openraft cluster");

        for server in nodes.values() {
            server
                .wait_all_shards_ready(Duration::from_secs(5))
                .await
                .expect("all shards elect leaders");
        }

        Self {
            _dirs: dirs,
            _oss_dir: oss_dir,
            archiver,
            peers,
            nodes,
            node_dirs,
            num_shards,
            trace,
        }
    }

    fn client(&self) -> WalClient {
        WalClient::new(
            ClusterRingDiscovery::StaticConfig(self.peers.clone()),
            self.num_shards,
        )
    }

    async fn shutdown_all(mut self) {
        let ids: Vec<u64> = self.nodes.keys().copied().collect();
        for id in ids {
            if let Some(node) = self.nodes.remove(&id) {
                node.shutdown().await;
            }
        }
    }
}

fn make_test_batch(block_index: u64, fill_byte: u8) -> WalBatchPayload {
    let prior = vec![0_u8; WAL_BLOCK_BYTES];
    let mut next = vec![0_u8; WAL_BLOCK_BYTES];
    next[0..128].fill(fill_byte);
    let op = encode_block_delta(block_index, Some(&prior), &next).expect("encode delta");
    WalBatchPayload::new(vec![op])
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn three_node_quorum_wal_commit_archival_purge_fencing_and_rpo0_recovery() {
    let cluster = ThreeNodeCluster::start(4).await;
    let client = cluster.client();

    // Commit 10 contiguous batches to `vol-alpha` and 4 batches to `vol-beta`.
    let t0 = Instant::now();
    for lsn in 1..=10_u64 {
        let payload = make_test_batch(lsn, u8::try_from(lsn).unwrap_or(1));
        let (outcome, _raft_idx) = client
            .append_batch("vol-alpha", 1, lsn, payload)
            .await
            .expect("commit vol-alpha");
        assert_eq!(
            outcome,
            WalAppendOutcome::Applied {
                epoch: 1,
                vol_lsn: lsn
            }
        );
    }
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_secs(5),
        "10 quorum commits unexpectedly slow: {elapsed:?}"
    );

    for lsn in 1..=4_u64 {
        let payload = make_test_batch(lsn, 0xCC);
        client
            .append_batch("vol-beta", 1, lsn, payload)
            .await
            .expect("commit vol-beta");
    }

    // Verify real fdatasync occurred on the shard's preallocated NVMe WAL segments.
    let alpha_shard = route_volume_to_shard("vol-alpha", 4);
    let total_fdatasyncs: u64 = cluster
        .nodes
        .values()
        .filter_map(|n| n.shard_log_stats(alpha_shard))
        .map(|s| s.fdatasync_count)
        .sum();
    assert!(
        total_fdatasyncs >= 10,
        "expected >= 10 real fdatasyncs across quorum nodes, got {total_fdatasyncs}"
    );

    // Archive & purge shard sequentially to OSS/R2.
    let report = client
        .archive_and_purge_shard(alpha_shard)
        .await
        .expect("archive and purge shard");
    assert!(report.archived_range.is_some());
    assert!(report.entries_archived >= 10);
    assert!(report.purged_up_to >= 10);

    // Verify FSM watermarks strictly satisfy `purged <= manifest <= segment <= committed`.
    let shard_state = client
        .get_shard_state(alpha_shard)
        .await
        .expect("get shard state");
    assert!(shard_state.purged_raft_index <= shard_state.manifest_committed_end);
    assert!(shard_state.manifest_committed_end <= shard_state.archived_segment_end);
    assert!(shard_state.archived_segment_end <= shard_state.committed_raft_index);
    assert_eq!(shard_state.purged_raft_index, report.purged_up_to);

    // Append 5 MORE batches AFTER archival+purge (these live in the unarchived Raft tail).
    for lsn in 11..=15_u64 {
        let payload = make_test_batch(lsn, u8::try_from(lsn).unwrap_or(11));
        client
            .append_batch("vol-alpha", 1, lsn, payload)
            .await
            .expect("commit post-purge vol-alpha");
    }

    // Atomic failover takeover: fence `vol-alpha` to epoch 2 and recover ALL 15 batches
    // (stitching OSS archived segment 1..=10 + unarchived Raft tail 11..=15!).
    let tail = client
        .fence_and_read_tail("vol-alpha", 0, true)
        .await
        .expect("fence and read stitched tail");
    assert_eq!(tail.new_epoch, 2);
    assert_eq!(tail.last_vol_lsn, 15);
    assert_eq!(tail.entries.len(), 15);
    for (idx, entry) in tail.entries.iter().enumerate() {
        let expected_lsn = (idx as u64) + 1;
        assert_eq!(entry.vol_lsn, expected_lsn);
        let mut block = vec![0_u8; WAL_BLOCK_BYTES];
        apply_block_delta(&entry.payload.ops[0], &mut block).expect("decode delta");
        assert!(
            block[0..128]
                .iter()
                .all(|&b| b == u8::try_from(expected_lsn).unwrap_or(0))
        );
    }

    // Adversarial Attack 1: Zombie epoch-1 writer MUST be rejected with StaleEpoch!
    let zombie_err = client
        .append_batch("vol-alpha", 1, 16, make_test_batch(16, 0xFF))
        .await
        .expect_err("stale epoch 1 MUST be rejected after FenceVolume(2)");
    assert!(matches!(
        zombie_err,
        WalClientError::FsmRejected(QuorumWalFsmError::StaleEpoch {
            current_epoch: 2,
            provided_epoch: 1
        })
    ));

    // Adversarial Attack 2: LSN gap (skipping 16 -> 17) MUST be rejected with LsnGap!
    let gap_err = client
        .append_batch("vol-alpha", 2, 17, make_test_batch(17, 0xAA))
        .await
        .expect_err("LSN gap MUST be rejected");
    assert!(matches!(
        gap_err,
        WalClientError::FsmRejected(QuorumWalFsmError::LsnGap {
            expected_lsn: 16,
            provided_lsn: 17
        })
    ));

    // Idempotent duplicate retry at epoch 2, LSN 16: first Applied, second AlreadyApplied.
    let (first_out, _) = client
        .append_batch("vol-alpha", 2, 16, make_test_batch(16, 0x77))
        .await
        .expect("epoch 2 LSN 16 first attempt");
    assert_eq!(
        first_out,
        WalAppendOutcome::Applied {
            epoch: 2,
            vol_lsn: 16
        }
    );
    let (retry_out, _) = client
        .append_batch("vol-alpha", 2, 16, make_test_batch(16, 0x77))
        .await
        .expect("epoch 2 LSN 16 idempotent retry");
    assert_eq!(
        retry_out,
        WalAppendOutcome::AlreadyApplied {
            epoch: 2,
            vol_lsn: 16
        }
    );

    // Verify trace recorder captured all key ILVM checkpoints.
    let events = cluster.trace.snapshot();
    assert!(events.iter().any(|e| e.checkpoint == "raft_append"));
    assert!(events.iter().any(|e| e.checkpoint == "raft_fence"));
    assert!(events.iter().any(|e| e.checkpoint == "oss_put_segment"));
    assert!(events.iter().any(|e| e.checkpoint == "oss_put_manifest"));
    assert!(events.iter().any(|e| e.checkpoint == "raft_purge"));

    cluster.shutdown_all().await;
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn three_node_raft_leader_kill_and_wiped_node_rebuild_preserves_rpo0() {
    let mut cluster = ThreeNodeCluster::start(1).await;
    let client = cluster.client();

    // Phase 1: Commit 12 batches across the healthy 3-node cluster.
    for lsn in 1..=12_u64 {
        client
            .append_batch(
                "vol-chaos",
                1,
                lsn,
                make_test_batch(lsn, u8::try_from(lsn).unwrap_or(1)),
            )
            .await
            .expect("phase 1 commit");
    }

    // Phase 2: Identify and abruptly KILL the current Raft leader!
    let killed_leader_id = cluster
        .nodes
        .get(&1)
        .expect("node 1")
        .shard_leader(0)
        .await
        .expect("shard 0 leader");
    let killed_node = cluster
        .nodes
        .remove(&killed_leader_id)
        .expect("remove leader");
    let killed_addr = killed_node.local_addr().to_string();
    killed_node.shutdown().await;

    // Phase 3: Surviving 2-of-3 quorum MUST elect a new leader and commit LSN 13..=24!
    for lsn in 13..=24_u64 {
        client
            .append_batch(
                "vol-chaos",
                1,
                lsn,
                make_test_batch(lsn, u8::try_from(lsn).unwrap_or(1)),
            )
            .await
            .expect("phase 3 commit on surviving 2-of-3 quorum");
    }

    // Phase 4: Completely WIPE the killed node's NVMe directory and rebuild it from scratch!
    let wiped_dir = cluster
        .node_dirs
        .get(&killed_leader_id)
        .expect("dir")
        .clone();
    std::fs::remove_dir_all(&wiped_dir).expect("wipe dead node nvme dir");
    std::fs::create_dir_all(&wiped_dir).expect("recreate empty nvme dir");

    // Trigger snapshot on the surviving leader so the rebuilt empty node catches up via snapshot.
    let surviving_leader_id = {
        let any_alive = cluster.nodes.values().next().expect("alive node");
        any_alive.shard_leader(0).await.expect("new leader")
    };
    cluster
        .nodes
        .get(&surviving_leader_id)
        .expect("surviving leader")
        .trigger_shard_snapshot(0)
        .await
        .expect("trigger snapshot on surviving leader");

    // Restart the wiped node on the exact same TCP address with an empty NVMe disk!
    let mut rebuild_cfg = WalNodeConfig::new(killed_leader_id, &killed_addr, wiped_dir);
    rebuild_cfg.num_shards = 1;
    rebuild_cfg.segment_config = SegmentWalConfig {
        segment_bytes: 256 * 1024,
        sync_on_append: true,
    };
    rebuild_cfg.heartbeat_interval_ms = 40;
    rebuild_cfg.election_timeout_min_ms = 120;
    rebuild_cfg.election_timeout_max_ms = 240;
    rebuild_cfg.archiver = Some(cluster.archiver.clone());
    let rebuilt_node = WalNodeServer::start(rebuild_cfg)
        .await
        .expect("restart wiped node");
    cluster.nodes.insert(killed_leader_id, rebuilt_node);

    // Wait briefly for snapshot + log catch-up to replicate onto the rebuilt node.
    tokio::time::sleep(Duration::from_millis(400)).await;

    // Commit one more batch (LSN 25) and then KILL the SECOND leader to prove
    // the rebuilt 3rd node truly holds full RPO=0 state and forms a fresh 2-of-3 quorum!
    client
        .append_batch("vol-chaos", 1, 25, make_test_batch(25, 25))
        .await
        .expect("commit LSN 25 with rebuilt node online");
    tokio::time::sleep(Duration::from_millis(200)).await;

    let second_killed = cluster
        .nodes
        .remove(&surviving_leader_id)
        .expect("remove second leader");
    second_killed.shutdown().await;

    // Rebuilt node + 3rd node form a new 2-of-3 quorum and recover ALL 25 batches with RPO = 0!
    let tail = client
        .fence_and_read_tail("vol-chaos", 0, true)
        .await
        .expect("RPO=0 recovery after wiping node 1 and killing node 2");
    assert_eq!(tail.new_epoch, 2);
    assert_eq!(tail.last_vol_lsn, 25);
    assert_eq!(tail.entries.len(), 25);
    for (idx, entry) in tail.entries.iter().enumerate() {
        assert_eq!(entry.vol_lsn, (idx as u64) + 1);
    }

    // Verify we can still commit at epoch 2 after double-failover!
    let (out, _) = client
        .append_batch(
            "vol-chaos",
            2,
            26,
            WalBatchPayload::new(vec![BlockDeltaOp::Discard { block_index: 5 }]),
        )
        .await
        .expect("commit epoch 2 after double failover");
    assert_eq!(
        out,
        WalAppendOutcome::Applied {
            epoch: 2,
            vol_lsn: 26
        }
    );

    // Also verify BasicNode membership type check compiles cleanly.
    let _check_node: BasicNode = BasicNode::new("127.0.0.1:0");

    cluster.shutdown_all().await;
}

#[tokio::test]
async fn three_node_runtime_trace_matches_ilvm_quorum_wal_contract() {
    let cluster = ThreeNodeCluster::start(1).await;
    let client = cluster.client();

    // Commit LSN 1 and LSN 2, archive + manifest + purge shard 0, then fence to epoch 2.
    client
        .append_batch("vol-trace", 1, 1, make_test_batch(1, 0x11))
        .await
        .expect("commit 1");
    client
        .append_batch("vol-trace", 1, 2, make_test_batch(2, 0x22))
        .await
        .expect("commit 2");
    client
        .archive_and_purge_shard(0)
        .await
        .expect("archive and purge shard 0");
    let (new_epoch, last_lsn) = client
        .fence_volume("vol-trace", None)
        .await
        .expect("fence vol-trace");
    assert_eq!(new_epoch, 2);
    assert_eq!(last_lsn, 2);

    if let Ok(out_path) = std::env::var("MABOX_WAL_TRACE_OUT") {
        cluster
            .trace
            .write_jsonl(&out_path)
            .expect("write ILVM trace jsonl");
    } else {
        let tmp = tempfile::NamedTempFile::new().expect("temp trace file");
        cluster
            .trace
            .write_jsonl(tmp.path())
            .expect("write ILVM trace jsonl");
        let content = std::fs::read_to_string(tmp.path()).expect("read trace");
        assert!(content.contains("\"primary_flush_batch\""));
        assert!(content.contains("\"archive_upload_segment\""));
        assert!(content.contains("\"archive_commit_manifest\""));
        assert!(content.contains("\"archive_purge_raft_log\""));
        assert!(content.contains("\"failover_fence_and_replay\""));
    }

    cluster.shutdown_all().await;
}

#[tokio::test]
async fn three_node_concurrent_fence_cas_and_read_linearizable_history() {
    let mut cluster = ThreeNodeCluster::start(1).await;
    let client = cluster.client();
    let history = JepsenHistoryRecorder::new();

    // Initialize `vol-lin` at epoch 1 (initial authoritative register value = 1).
    history.record_write_init(0, 1);

    // Run 6 rounds of concurrent CAS fencing (`epoch -> epoch + 1`) + linearizable reads
    // across 4 concurrent processes, killing the Raft leader mid-run at round 3!
    for round in 1..=6_u64 {
        if round == 4 {
            let leader_id = cluster
                .nodes
                .get(&1)
                .expect("node 1")
                .shard_leader(0)
                .await
                .expect("shard 0 leader");
            if let Some(leader) = cluster.nodes.remove(&leader_id) {
                leader.shutdown().await;
            }
        }

        let from_epoch = round;
        let to_epoch = round + 1;

        let mut tasks = Vec::new();
        // Two contending workers race to FenceVolume(vol-lin, target = round + 1):
        // Strictly AT MOST ONE may succeed (CAS `from_epoch -> to_epoch`).
        for worker in 1..=2_u64 {
            let c = client.clone();
            let h = history.clone();
            tasks.push(tokio::spawn(async move {
                h.invoke_cas(worker, from_epoch, to_epoch);
                match c.fence_volume("vol-lin", Some(to_epoch)).await {
                    Ok((new_ep, _)) if new_ep == to_epoch => {
                        h.complete_cas(worker, "ok", from_epoch, to_epoch);
                    }
                    Ok(_) | Err(WalClientError::FsmRejected(_)) => {
                        h.complete_cas(worker, "fail", from_epoch, to_epoch);
                    }
                    Err(WalClientError::Transport(_)) => {
                        h.complete_cas(worker, "info", from_epoch, to_epoch);
                    }
                }
            }));
        }
        // Two concurrent reader workers issue linearizable ReadIndex reads (`get_volume_state`).
        for reader in 3..=4_u64 {
            let c = client.clone();
            let h = history.clone();
            tasks.push(tokio::spawn(async move {
                h.invoke_read(reader);
                match c.get_volume_state("vol-lin").await {
                    Ok(st) => h.complete_read(reader, "ok", Some(st.current_epoch)),
                    Err(_) => h.complete_read(reader, "fail", None),
                }
            }));
        }

        for t in tasks {
            t.await.expect("worker join");
        }
    }

    if let Ok(out_path) = std::env::var("MABOX_WAL_HISTORY_OUT") {
        history
            .write_jsonl(&out_path)
            .expect("write jepsen history jsonl");
    } else {
        let tmp = tempfile::NamedTempFile::new().expect("temp history");
        history
            .write_jsonl(tmp.path())
            .expect("write jepsen history jsonl");
        let content = std::fs::read_to_string(tmp.path()).expect("read history");
        assert!(content.contains("\"f\":\"cas\""));
        assert!(content.contains("\"f\":\"read\""));
    }

    cluster.shutdown_all().await;
}
