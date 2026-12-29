//! Node-side multi-rank sharded checkpoint flush (Tier-2 `WriteBack` `NVMe` Ring
//! vs direct Tier-3 OSS) and crash-safe atomic `step_N.manifest.json` barrier
//! persistence (`INV-S44`, Issue #234).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Write};
use std::path::{Path, PathBuf};

use mabox_core::fsm::gang_job::{
    CheckpointStorageTier, GangManifestBarrier, RankCheckpointShard, commit_gang_manifest_barrier,
};
use mabox_protocol::{
    GangCheckpointManifestWire, GangCheckpointShardWire, decode_gang_manifest_json,
    encode_gang_manifest_json, gang_manifest_filename,
};
use mabox_storage::{
    ArtifactBackend, Digest, LayerStore, StorageError, Tier2WriteBackStore, WriteBackReplication,
    compute_file_sha256,
};

/// Flushes a single rank's checkpoint shard (`payload`) into the local Tier-2
/// `WriteBack` `NVMe` Ring (with async background spillover to Tier-3 OSS),
/// returning a verified [`GangCheckpointShardWire`].
///
/// # Errors
///
/// Returns [`io::Error`] if `payload` is empty or the Tier-2 `WriteBack` `NVMe`
/// Ring rejects or fails to persist the shard.
pub fn flush_rank_shard_to_tier2_writeback(
    writeback: &Tier2WriteBackStore,
    job_id: &str,
    step: u64,
    rank: u32,
    payload: &[u8],
) -> io::Result<GangCheckpointShardWire> {
    if payload.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkpoint shard payload must be non-empty",
        ));
    }
    let digest = Digest::from_bytes(payload);
    let content_length = u64::try_from(payload.len()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkpoint shard payload length overflow",
        )
    })?;
    let mut cursor = Cursor::new(payload);
    writeback
        .accept_writeback_stream(
            &digest,
            content_length,
            WriteBackReplication::Single,
            &[],
            true,
            &mut cursor,
        )
        .map_err(|err| io::Error::other(format!("tier2 writeback flush failed: {err}")))?;
    Ok(GangCheckpointShardWire {
        rank,
        digest_sha256: digest.as_str().to_owned(),
        size_bytes: content_length,
        uri: format!("tier2://writeback/{job_id}/step-{step}/rank-{rank}/{digest}"),
    })
}

/// Flushes a single rank's checkpoint shard file directly to a Tier-3 remote
/// [`ArtifactBackend`] (used as the direct-S3/GCS/R2 OFF baseline for Spot 30s
/// evacuation ablations and explicit Tier-3 archival).
///
/// # Errors
///
/// Returns [`StorageError`] if hashing or uploading the shard blob fails.
pub fn flush_rank_shard_file_to_tier3_direct(
    backend: &dyn ArtifactBackend,
    shard_file: &Path,
    job_id: &str,
    step: u64,
    rank: u32,
) -> Result<GangCheckpointShardWire, StorageError> {
    let meta = fs::metadata(shard_file).map_err(StorageError::Io)?;
    if meta.len() == 0 {
        return Err(StorageError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "checkpoint shard file must be non-empty",
        )));
    }
    let digest = compute_file_sha256(shard_file)?;
    backend.publish_blob(&digest, shard_file)?;
    Ok(GangCheckpointShardWire {
        rank,
        digest_sha256: digest.as_str().to_owned(),
        size_bytes: meta.len(),
        uri: format!("tier3://oss/{job_id}/step-{step}/rank-{rank}/{digest}"),
    })
}

/// Atomically validates and commits `step_N.manifest.json` inside `manifest_dir`
/// strictly AFTER all `0..world_size` ranks stage verified shards (`INV-S44`).
///
/// Uses write-temp + `sync_all()` + atomic rename so a crash mid-write NEVER
/// corrupts or overwrites `step_{N-1}.manifest.json`.
///
/// # Errors
///
/// Fails closed if any rank shard is missing/corrupt, if `next_step` is not
/// strictly monotonic over `previous`, or if atomic disk persistence fails.
#[allow(clippy::too_many_arguments)]
pub fn commit_manifest_barrier_atomic(
    manifest_dir: &Path,
    job_id: &str,
    world_size: u32,
    epoch: u64,
    next_step: u64,
    storage_tier: CheckpointStorageTier,
    committed_unix_ms: u64,
    staged_shards: &BTreeMap<u32, GangCheckpointShardWire>,
    previous: Option<&GangCheckpointManifestWire>,
) -> io::Result<GangCheckpointManifestWire> {
    let core_staged: BTreeMap<u32, RankCheckpointShard> = staged_shards
        .iter()
        .map(|(&rank, shard)| {
            (
                rank,
                RankCheckpointShard {
                    rank: shard.rank,
                    digest_sha256: shard.digest_sha256.clone(),
                    size_bytes: shard.size_bytes,
                    uri: shard.uri.clone(),
                },
            )
        })
        .collect();
    let prev_core = previous.map(wire_to_core_manifest).transpose()?;
    let committed = commit_gang_manifest_barrier(
        job_id,
        world_size,
        epoch,
        next_step,
        storage_tier,
        committed_unix_ms,
        &core_staged,
        prev_core.as_ref(),
    )
    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;

    let wire = core_to_wire_manifest(&committed);
    let encoded = encode_gang_manifest_json(&wire)?;
    fs::create_dir_all(manifest_dir)?;

    let final_name = gang_manifest_filename(next_step);
    let final_path = manifest_dir.join(&final_name);
    let tmp_path = manifest_dir.join(format!("{final_name}.tmp.e{epoch}"));
    write_and_atomic_rename(&tmp_path, &final_path, &encoded)?;
    Ok(wire)
}

/// Scans `manifest_dir` for the highest valid committed `step_N.manifest.json`
/// barrier, ignoring any partial `.tmp.*` files left behind by mid-checkpoint
/// crashes (`INV-S44`).
///
/// # Errors
///
/// Returns [`io::Error`] if `manifest_dir` exists but cannot be read.
pub fn load_latest_committed_manifest(
    manifest_dir: &Path,
) -> io::Result<Option<GangCheckpointManifestWire>> {
    if !manifest_dir.exists() {
        return Ok(None);
    }
    let mut best: Option<GangCheckpointManifestWire> = None;
    for entry in fs::read_dir(manifest_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("step_") || !name_str.ends_with(".manifest.json") {
            continue;
        }
        let Ok(bytes) = fs::read(entry.path()) else {
            continue;
        };
        let Ok(manifest) = decode_gang_manifest_json(&bytes) else {
            continue;
        };
        let replace = match &best {
            None => true,
            Some(prev) => manifest.step > prev.step,
        };
        if replace {
            best = Some(manifest);
        }
    }
    Ok(best)
}

/// Reads a rank's committed checkpoint shard from local [`LayerStore`] (backing
/// the Tier-2 `WriteBack` `NVMe` Ring) and verifies exact SHA-256 integrity before
/// returning bytes to cross-node `Hydrate`.
///
/// # Errors
///
/// Returns [`io::ErrorKind::InvalidData`] if the digest is malformed or stored
/// bytes fail SHA-256 verification, or [`io::ErrorKind::NotFound`] if missing.
pub fn read_and_verify_rank_shard(
    storage: &LayerStore,
    shard: &GangCheckpointShardWire,
) -> io::Result<Vec<u8>> {
    let expected = Digest::parse(shard.digest_sha256.clone())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err.to_string()))?;
    let (_, blob_path) = storage
        .ensure_blob_local(&expected)
        .map_err(|err| io::Error::new(io::ErrorKind::NotFound, err.to_string()))?;
    let data = fs::read(&blob_path)?;
    let actual = Digest::from_bytes(&data);
    if actual != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "rank {} shard SHA-256 mismatch: expected {}, got {}",
                shard.rank, expected, actual
            ),
        ));
    }
    Ok(data)
}

fn write_and_atomic_rename(tmp_path: &PathBuf, final_path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = File::create(tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp_path, final_path)?;
    Ok(())
}

fn wire_to_core_manifest(wire: &GangCheckpointManifestWire) -> io::Result<GangManifestBarrier> {
    let tier = match wire.storage_tier.as_str() {
        "tier2_write_back_nvme" => CheckpointStorageTier::Tier2WriteBackNvme,
        "tier3_oss" => CheckpointStorageTier::Tier3Oss,
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unknown manifest storage_tier {other:?}"),
            ));
        }
    };
    let shards = wire
        .shards
        .iter()
        .map(|(&rank, s)| {
            (
                rank,
                RankCheckpointShard {
                    rank: s.rank,
                    digest_sha256: s.digest_sha256.clone(),
                    size_bytes: s.size_bytes,
                    uri: s.uri.clone(),
                },
            )
        })
        .collect();
    Ok(GangManifestBarrier {
        job_id: wire.job_id.clone(),
        step: wire.step,
        world_size: wire.world_size,
        epoch: wire.epoch,
        storage_tier: tier,
        shards,
        committed_unix_ms: wire.committed_unix_ms,
    })
}

fn core_to_wire_manifest(core: &GangManifestBarrier) -> GangCheckpointManifestWire {
    let storage_tier = match core.storage_tier {
        CheckpointStorageTier::Tier2WriteBackNvme => "tier2_write_back_nvme",
        CheckpointStorageTier::Tier3Oss => "tier3_oss",
    };
    let shards = core
        .shards
        .iter()
        .map(|(&rank, s)| {
            (
                rank,
                GangCheckpointShardWire {
                    rank: s.rank,
                    digest_sha256: s.digest_sha256.clone(),
                    size_bytes: s.size_bytes,
                    uri: s.uri.clone(),
                },
            )
        })
        .collect();
    GangCheckpointManifestWire {
        job_id: core.job_id.clone(),
        step: core.step,
        world_size: core.world_size,
        epoch: core.epoch,
        storage_tier: storage_tier.to_owned(),
        shards,
        committed_unix_ms: core.committed_unix_ms,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use mabox_storage::{LayerStoreConfig, Tier2WriteBackConfig};

    use super::*;

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn tier2_writeback_sharded_checkpoint_barrier_and_mid_crash_recovery_issue_234() {
        let root = temp_dir("mabox-gang-ckpt-234");
        let storage_root = root.join("layer-store");
        let oss_root = root.join("tier3-oss");
        let manifest_dir = root.join("manifests");

        let backend = Arc::new(LayerStore::new(&oss_root));
        let storage = Arc::new(LayerStore::with_backend(
            storage_root,
            LayerStoreConfig::default(),
            backend.clone(),
        ));
        let writeback =
            Tier2WriteBackStore::open(Arc::clone(&storage), Tier2WriteBackConfig::default())
                .expect("tier2 writeback");

        // Empty payload fails closed.
        assert!(flush_rank_shard_to_tier2_writeback(&writeback, "job-1", 1, 0, &[]).is_err());

        // Step 1: Flush both rank 0 and rank 1 shards into Tier-2 WriteBack NVMe Ring.
        let shard0_data = vec![0xA5u8; 256 * 1024];
        let shard1_data = vec![0x5Au8; 256 * 1024];
        let s0 = flush_rank_shard_to_tier2_writeback(&writeback, "job-1", 1, 0, &shard0_data)
            .expect("flush rank 0");
        let s1 = flush_rank_shard_to_tier2_writeback(&writeback, "job-1", 1, 1, &shard1_data)
            .expect("flush rank 1");

        // Partial commit with only rank 0 fails closed without creating step_1.manifest.json.
        let mut partial = BTreeMap::new();
        partial.insert(0, s0.clone());
        assert!(
            commit_manifest_barrier_atomic(
                &manifest_dir,
                "job-1",
                2,
                1,
                1,
                CheckpointStorageTier::Tier2WriteBackNvme,
                1_000,
                &partial,
                None,
            )
            .is_err()
        );
        assert_eq!(load_latest_committed_manifest(&manifest_dir).unwrap(), None);

        // Full 2-rank barrier commits step_1.manifest.json atomically.
        partial.insert(1, s1.clone());
        let step1 = commit_manifest_barrier_atomic(
            &manifest_dir,
            "job-1",
            2,
            1,
            1,
            CheckpointStorageTier::Tier2WriteBackNvme,
            1_000,
            &partial,
            None,
        )
        .expect("commit step 1");
        assert_eq!(step1.step, 1);
        assert!(manifest_dir.join("step_1.manifest.json").exists());

        // Simulate mid-step-2 crash: dangling .tmp file + incomplete rank-0-only commit fail closed
        // while leaving step_1.manifest.json intact and readable!
        fs::write(
            manifest_dir.join("step_2.manifest.json.tmp.e1"),
            b"{\"truncated\":",
        )
        .expect("write partial tmp");
        let mut partial_step2 = BTreeMap::new();
        partial_step2.insert(0, s0.clone());
        assert!(
            commit_manifest_barrier_atomic(
                &manifest_dir,
                "job-1",
                2,
                1,
                2,
                CheckpointStorageTier::Tier2WriteBackNvme,
                2_000,
                &partial_step2,
                Some(&step1),
            )
            .is_err()
        );
        let latest = load_latest_committed_manifest(&manifest_dir)
            .expect("load latest")
            .expect("step 1 intact");
        assert_eq!(latest, step1);

        // Read back and SHA-256 verify shards for cross-node Hydrate.
        assert_eq!(
            read_and_verify_rank_shard(&storage, &s0).expect("read s0"),
            shard0_data
        );
        assert_eq!(
            read_and_verify_rank_shard(&storage, &s1).expect("read s1"),
            shard1_data
        );

        // Direct Tier-3 OSS shard upload path (baseline OFF path) works identically.
        let empty_file = root.join("empty.bin");
        fs::write(&empty_file, b"").expect("write empty");
        assert!(
            flush_rank_shard_file_to_tier3_direct(backend.as_ref(), &empty_file, "job-1", 2, 0)
                .is_err()
        );
        let shard_file = root.join("rank0.bin");
        fs::write(&shard_file, &shard0_data).expect("write shard file");
        let t3_shard =
            flush_rank_shard_file_to_tier3_direct(backend.as_ref(), &shard_file, "job-1", 2, 0)
                .expect("tier3 upload");
        assert_eq!(t3_shard.digest_sha256, s0.digest_sha256);
        assert_eq!(t3_shard.size_bytes, shard0_data.len() as u64);
        assert!(t3_shard.uri.starts_with("tier3://oss/"));

        // Step 2 commit on Tier-3 advances latest manifest strictly above Step 1.
        let mut step2_shards = BTreeMap::new();
        step2_shards.insert(0, t3_shard);
        step2_shards.insert(1, s1);
        let step2 = commit_manifest_barrier_atomic(
            &manifest_dir,
            "job-1",
            2,
            1,
            2,
            CheckpointStorageTier::Tier3Oss,
            3_000,
            &step2_shards,
            Some(&step1),
        )
        .expect("commit step 2");
        assert_eq!(
            load_latest_committed_manifest(&manifest_dir).unwrap(),
            Some(step2.clone())
        );
        // Valid-JSON files with wrong suffix (.tmp) OR wrong prefix (other_) must be ignored.
        let mut step99_fake = step2;
        step99_fake.step = 99;
        let fake_bytes =
            mabox_protocol::encode_gang_manifest_json(&step99_fake).expect("encode fake step 99");
        fs::write(
            manifest_dir.join("step_99.manifest.json.tmp.123"),
            &fake_bytes,
        )
        .expect("write valid tmp");
        fs::write(manifest_dir.join("other_99.manifest.json"), &fake_bytes)
            .expect("write valid wrong prefix");
        assert_eq!(
            load_latest_committed_manifest(&manifest_dir)
                .unwrap()
                .map(|m| m.step),
            Some(2)
        );
        // Non-existent manifest dir returns Ok(None).
        assert_eq!(
            load_latest_committed_manifest(&root.join("missing")).unwrap(),
            None
        );

        // Corrupting the on-disk shard blob fails SHA-256 verification fail-closed.
        let (_, blob_path) = storage
            .ensure_blob_local(&Digest::parse(s0.digest_sha256.clone()).unwrap())
            .unwrap();
        fs::write(&blob_path, b"corrupted-bytes").expect("corrupt blob");
        assert!(read_and_verify_rank_shard(&storage, &s0).is_err());

        // Malformed or missing shard digest fails closed; corrupt manifest files ignored.
        let mut bad_digest_shard = s0.clone();
        bad_digest_shard.digest_sha256 = "invalid-digest".to_owned();
        assert!(read_and_verify_rank_shard(&storage, &bad_digest_shard).is_err());
        let mut missing_shard = s0;
        missing_shard.digest_sha256 = "f".repeat(64);
        assert!(read_and_verify_rank_shard(&storage, &missing_shard).is_err());

        fs::write(manifest_dir.join("notes.txt"), b"ignore").expect("write non-manifest");
        fs::write(manifest_dir.join("step_99.manifest.json"), b"{corrupt").expect("write corrupt");
        assert_eq!(
            load_latest_committed_manifest(&manifest_dir)
                .unwrap()
                .map(|m| m.step),
            Some(2)
        );
        let mut bad_prev_tier = step1;
        bad_prev_tier.storage_tier = "unknown_tier".to_owned();
        assert!(
            commit_manifest_barrier_atomic(
                &manifest_dir,
                "job-1",
                2,
                1,
                3,
                CheckpointStorageTier::Tier3Oss,
                4_000,
                &step2_shards,
                Some(&bad_prev_tier),
            )
            .is_err()
        );

        writeback.shutdown();
        let _ = fs::remove_dir_all(&root);
    }
}
