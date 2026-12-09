//! End-to-end `mabox-ublk` (`QuorumWalCowBlockDevice` over `LazyCowRootfsDevice`)
//! integrated with a 3-node `openraft` `mabox-wal` cluster for host failover,
//! discard, OSS archival, and zombie-writer fencing (Issue #121, `INV-S19`, `INV-L6`).

use std::fs;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use mabox_ublk::{
    COW_BLOCK_BYTES, CowBlockDevice, LazyCowRootfsDevice, QuorumWalCowBlockDevice,
    QuorumWalDeviceConfig,
};
use mabox_wal::{
    ClusterRingDiscovery, SegmentWalConfig, ShardOssArchiver, SyncWalClient, WalNodeConfig,
    WalNodeServer, WalPeer, WalWriterPhase,
};
use object_store::local::LocalFileSystem;

#[test]
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn ublk_quorum_wal_cow_device_failover_discard_and_zombie_fencing_e2e() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .expect("build tokio runtime");

    let oss_dir = tempfile::tempdir().expect("oss tempdir");
    let oss_store = Arc::new(LocalFileSystem::new_with_prefix(oss_dir.path()).expect("local oss"));
    let archiver = ShardOssArchiver::new(oss_store, "ublk-wal-e2e");

    // Start a real 3-node openraft `mabox-wal` cluster.
    let (peers, servers, _node_dirs) = rt.block_on(async {
        let mut dirs = Vec::new();
        let mut servers = Vec::new();
        let mut peers = Vec::new();
        for node_id in 1..=3_u64 {
            let dir = tempfile::tempdir().expect("node dir");
            let mut cfg = WalNodeConfig::new(node_id, "127.0.0.1:0", dir.path().to_path_buf());
            cfg.num_shards = 4;
            cfg.segment_config = SegmentWalConfig {
                segment_bytes: 256 * 1024,
                sync_on_append: true,
            };
            cfg.heartbeat_interval_ms = 40;
            cfg.election_timeout_min_ms = 120;
            cfg.election_timeout_max_ms = 240;
            cfg.archiver = Some(archiver.clone());
            let srv = WalNodeServer::start(cfg).await.expect("start wal node");
            peers.push(WalPeer {
                node_id,
                addr: srv.local_addr().to_string(),
                zone: Some(format!("rack-{node_id}")),
            });
            servers.push(srv);
            dirs.push(dir);
        }
        let discovery = ClusterRingDiscovery::StaticConfig(peers.clone());
        servers[0]
            .initialize_cluster(&discovery)
            .await
            .expect("init 3-node wal cluster");
        for srv in &servers {
            srv.wait_all_shards_ready(Duration::from_secs(5))
                .await
                .expect("wait shards ready");
        }
        (peers, servers, dirs)
    });

    // Build a shared immutable 256 KiB base disk image (64 blocks of 4 KiB).
    let work_dir = tempfile::tempdir().expect("work dir");
    let base_path = work_dir.path().join("base-rootfs.ext4");
    let mut base_bytes = vec![0_u8; 64 * COW_BLOCK_BYTES];
    for blk in 0..64_usize {
        let start = blk * COW_BLOCK_BYTES;
        base_bytes[start..start + COW_BLOCK_BYTES].fill(u8::try_from((blk % 200) + 1).unwrap_or(1));
    }
    fs::write(&base_path, &base_bytes).expect("write base image");

    let discovery = ClusterRingDiscovery::StaticConfig(peers.clone());
    let sync_client_a = SyncWalClient::new(discovery.clone(), 4).expect("sync wal client A");
    let sync_client_b = SyncWalClient::new(discovery.clone(), 4).expect("sync wal client B");

    // Host A attaches `vol-sqlite-ha` backed by `LazyCowRootfsDevice` + `QuorumWalCowBlockDevice`.
    let overlay_a = work_dir.path().join("host-a-overlay.cow");
    let dev_a_inner = LazyCowRootfsDevice::from_local_file(&base_path, &overlay_a)
        .expect("open host A cow rootfs");
    let dev_a = QuorumWalCowBlockDevice::new(
        dev_a_inner,
        sync_client_a,
        QuorumWalDeviceConfig::new("vol-sqlite-ha"),
    );

    // Flush 1 (LSN 1): multi-block write + sub-block RMW update.
    let mut expected_committed = base_bytes.clone();
    let write1 = vec![0x42_u8; 2 * COW_BLOCK_BYTES];
    dev_a.write_at(4 * COW_BLOCK_BYTES as u64, &write1).expect("write1");
    expected_committed[4 * COW_BLOCK_BYTES..6 * COW_BLOCK_BYTES].copy_from_slice(&write1);

    let partial = b"SQLITE-HEADER-COMMIT-1";
    dev_a.write_at(128, partial).expect("partial write1");
    expected_committed[128..128 + partial.len()].copy_from_slice(partial);

    dev_a.flush().expect("quorum flush 1 (LSN 1)");
    assert_eq!(dev_a.stats().durable_lsn, 1);

    // Flush 2 (LSN 2): discard block 10 (must zero block 10 across failover!) + overwrite block 4.
    dev_a
        .discard(10 * COW_BLOCK_BYTES as u64, COW_BLOCK_BYTES as u64)
        .expect("discard block 10");
    expected_committed[10 * COW_BLOCK_BYTES..11 * COW_BLOCK_BYTES].fill(0);

    let patch_blk4 = b"SECOND-TX-DELTA-PAYLOAD";
    dev_a
        .write_at(4 * COW_BLOCK_BYTES as u64 + 512, patch_blk4)
        .expect("patch blk4");
    expected_committed[4 * COW_BLOCK_BYTES + 512..4 * COW_BLOCK_BYTES + 512 + patch_blk4.len()]
        .copy_from_slice(patch_blk4);

    dev_a.flush().expect("quorum flush 2 (LSN 2)");
    assert_eq!(dev_a.stats().durable_lsn, 2);

    // Archive & purge shard to OSS/R2 mid-stream (LSN 1..=2 move to OSS segment).
    let shard_id = mabox_wal::route_volume_to_shard("vol-sqlite-ha", 4);
    let async_client = mabox_wal::WalClient::new(discovery, 4);
    let archive_report = rt
        .block_on(async_client.archive_and_purge_shard(shard_id))
        .expect("archive shard to OSS");
    assert!(archive_report.purged_up_to >= 2);

    // Flush 3 (LSN 3): post-purge write (lives in unarchived Raft tail).
    let tail_payload = b"POST-ARCHIVE-TAIL-LSN-3";
    dev_a
        .write_at(20 * COW_BLOCK_BYTES as u64 + 64, tail_payload)
        .expect("write3");
    expected_committed[20 * COW_BLOCK_BYTES + 64..20 * COW_BLOCK_BYTES + 64 + tail_payload.len()]
        .copy_from_slice(tail_payload);
    dev_a.flush().expect("quorum flush 3 (LSN 3)");
    assert_eq!(dev_a.stats().durable_lsn, 3);

    // Uncommitted dirty write on Host A (NO flush before host crash -> MUST NOT leak to Host B!).
    dev_a
        .write_at(30 * COW_BLOCK_BYTES as u64, b"UNCOMMITTED-CRASH-DATA")
        .expect("unflushed local write");

    // === HOST A CRASH / FAILOVER TO HOST B ===
    // Host B starts from ONLY the clean base image (zero Host A overlay!).
    let overlay_b = work_dir.path().join("host-b-overlay.cow");
    let dev_b_inner = LazyCowRootfsDevice::from_local_file(&base_path, &overlay_b)
        .expect("open host B clean cow rootfs");
    let (dev_b, replayed_batches) = QuorumWalCowBlockDevice::recover_and_attach(
        dev_b_inner,
        sync_client_b,
        "vol-sqlite-ha",
        0,
        true,
    )
    .expect("Host B RPO=0 takeover");

    assert_eq!(replayed_batches, 3);
    assert_eq!(dev_b.stats().epoch, 2);
    assert_eq!(dev_b.stats().durable_lsn, 3);

    // Byte-for-byte verification of EVERY 4 KiB block on Host B against committed prefix!
    let mut actual_b = vec![0_u8; expected_committed.len()];
    dev_b.read_at(0, &mut actual_b).expect("read full disk B");
    assert_eq!(
        actual_b, expected_committed,
        "Host B recovered disk MUST match exact committed prefix (RPO=0, zero uncommitted leaks)"
    );

    // === ZOMBIE HOST A SPLIT-BRAIN ATTACK ===
    // Host A wakes up from a freeze and tries to flush its uncommitted dirty write at epoch 1!
    let zombie_flush = dev_a.flush();
    assert!(
        zombie_flush.is_err(),
        "Host A flush at stale epoch 1 MUST fail closed after Host B fenced to epoch 2"
    );
    assert_eq!(
        zombie_flush.unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert_eq!(dev_a.stats().phase, WalWriterPhase::FencedOut);
    // Subsequent local writes on fenced Host A are ALSO rejected fail-closed!
    assert_eq!(
        dev_a
            .write_at(0, b"ZOMBIE-WRITE")
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    // Host B continues writing and flushing cleanly at epoch 2 (LSN 4)!
    dev_b
        .write_at(40 * COW_BLOCK_BYTES as u64, b"HOST-B-EPOCH-2-COMMIT")
        .expect("host B write");
    dev_b.flush().expect("host B flush LSN 4");
    assert_eq!(dev_b.stats().durable_lsn, 4);
    assert_eq!(dev_b.stats().epoch, 2);

    rt.block_on(async {
        for srv in servers {
            srv.shutdown().await;
        }
    });
}
