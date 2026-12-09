//! Shard-level sequential OSS/R2 segment archival, manifest commit, and safe
//! `openraft::purge_log` truncation (`INV-S19`, `INV-L6`, Invariant #1).
//!
//! Never purges per-volume out-of-order: instead archives contiguous Raft-index
//! ranges `[start_index..=end_index]` of the entire shard into an immutable
//! LZ4+CRC32C segment blob on OSS/R2, commits the updated shard manifest
//! (`manifest.json`), and ONLY THEN authorizes `openraft::trigger().purge_log(end_index)`.

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;

use bytes::Bytes;
use object_store::path::Path as ObjPath;
use object_store::{ObjectStore, ObjectStoreExt};
use serde::{Deserialize, Serialize};

use crate::raft_types::{CommittedWalEntry, WalTypeConfig};
use crate::state_machine::WalStateMachine;

/// Immutable metadata entry inside a shard's OSS/R2 `manifest.json`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ArchivedSegmentMeta {
    pub shard_id: u16,
    pub start_raft_index: u64,
    pub end_raft_index: u64,
    pub object_key: String,
    pub entry_count: u64,
    pub crc32c: u32,
    /// Distinct volume IDs present in this segment (allows O(1) skip during recovery!).
    pub volumes_touched: BTreeSet<String>,
}

/// Authoritative shard manifest persisted at `{prefix}/shards/shard-{id:04}/manifest.json`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShardArchiveManifest {
    pub schema_version: u32,
    pub shard_id: u16,
    pub last_archived_raft_index: u64,
    pub segments: Vec<ArchivedSegmentMeta>,
}

/// Binary payload persisted inside each immutable archived shard segment blob.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ArchivedSegmentBlob {
    shard_id: u16,
    start_raft_index: u64,
    end_raft_index: u64,
    entries: Vec<CommittedWalEntry>,
}

/// Outcome of one shard-sequential archive + manifest commit + purge cycle.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShardArchiveReport {
    pub shard_id: u16,
    pub archived_range: Option<(u64, u64)>,
    pub entries_archived: usize,
    pub purged_up_to: u64,
    pub segment_object_key: Option<String>,
}

/// Shard-sequential OSS/R2 archiver and failover recovery reader.
#[derive(Clone)]
pub struct ShardOssArchiver {
    store: Arc<dyn ObjectStore>,
    prefix: String,
}

impl ShardOssArchiver {
    /// Creates a new archiver backed by any `object_store::ObjectStore` (S3, R2,
    /// GCS, local FS, or in-memory store).
    #[must_use]
    pub fn new(store: Arc<dyn ObjectStore>, prefix: impl Into<String>) -> Self {
        let prefix = prefix.into().trim_matches('/').to_owned();
        Self { store, prefix }
    }

    fn manifest_key(&self, shard_id: u16) -> String {
        if self.prefix.is_empty() {
            format!("shards/shard-{shard_id:04}/manifest.json")
        } else {
            format!("{}/shards/shard-{shard_id:04}/manifest.json", self.prefix)
        }
    }

    fn segment_key(&self, shard_id: u16, start_idx: u64, end_idx: u64) -> String {
        if self.prefix.is_empty() {
            format!("shards/shard-{shard_id:04}/seg-{start_idx:012}-{end_idx:012}.walz")
        } else {
            format!(
                "{}/shards/shard-{shard_id:04}/seg-{start_idx:012}-{end_idx:012}.walz",
                self.prefix
            )
        }
    }

    /// Loads the current shard manifest from OSS/R2 (returns empty manifest if absent).
    ///
    /// # Errors
    ///
    /// Returns an I/O error if OSS read fails or JSON is corrupt.
    pub async fn load_manifest(&self, shard_id: u16) -> io::Result<ShardArchiveManifest> {
        let key = self.manifest_key(shard_id);
        let path = ObjPath::from(key.as_str());
        match self.store.get(&path).await {
            Ok(result) => {
                let bytes = result.bytes().await.map_err(io::Error::other)?;
                let manifest: ShardArchiveManifest = serde_json::from_slice(&bytes)
                    .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
                Ok(manifest)
            }
            Err(object_store::Error::NotFound { .. }) => Ok(ShardArchiveManifest {
                schema_version: 1,
                shard_id,
                last_archived_raft_index: 0,
                segments: Vec::new(),
            }),
            Err(err) => Err(io::Error::other(format!(
                "load shard manifest {key} failed: {err}"
            ))),
        }
    }

    /// Executes one full shard-sequential archival + manifest commit + safe `purge_log` cycle:
    /// 1. Reads contiguous unarchived Raft entries `[archived_segment_end+1 ..= committed_raft_index]`.
    /// 2. Compresses and uploads the immutable segment blob to OSS/R2 + advances `RecordSegmentUploaded`.
    /// 3. Commits the updated shard `manifest.json` to OSS/R2 + advances `RecordManifestCommitted`.
    /// 4. ONLY AFTER BOTH succeed, validates `authorize_purge_log(end_idx)` via `QuorumWalShardFsm`
    ///    and triggers `raft.trigger().purge_log(end_idx)`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if OSS upload, manifest commit, or Raft purge fails.
    pub async fn archive_and_purge_shard(
        &self,
        raft: &openraft::Raft<WalTypeConfig, WalStateMachine>,
        state_machine: &WalStateMachine,
    ) -> io::Result<ShardArchiveReport> {
        let shard_id = state_machine.shard_id();
        let fsm = state_machine.shard_fsm_state();
        let Some((start_idx, end_idx)) = fsm.pending_archive_range() else {
            // Check if a previously committed manifest still needs purge_log catch-up.
            if let Some(purge_target) = fsm.safe_purge_watermark() {
                if state_machine
                    .authorize_purge_log(purge_target)
                    .map_err(|e| io::Error::other(e.to_string()))?
                {
                    raft.trigger()
                        .purge_log(purge_target)
                        .await
                        .map_err(|e| io::Error::other(format!("raft purge_log failed: {e}")))?;
                }
                return Ok(ShardArchiveReport {
                    shard_id,
                    archived_range: None,
                    entries_archived: 0,
                    purged_up_to: purge_target,
                    segment_object_key: None,
                });
            }
            return Ok(ShardArchiveReport {
                shard_id,
                archived_range: None,
                entries_archived: 0,
                purged_up_to: fsm.purged_raft_index,
                segment_object_key: None,
            });
        };

        let entries = state_machine.unarchived_entries_in_range(start_idx, end_idx);
        let volumes_touched: BTreeSet<String> = entries.iter().map(|e| e.vol_id.clone()).collect();
        let entry_count = entries.len();

        let blob = ArchivedSegmentBlob {
            shard_id,
            start_raft_index: start_idx,
            end_raft_index: end_idx,
            entries,
        };
        let raw_json = serde_json::to_vec(&blob)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let compressed = lz4_flex::compress_prepend_size(&raw_json);
        let crc = crc32c::crc32c(&compressed);

        // Step 1: Upload immutable shard segment blob to OSS/R2.
        let seg_key = self.segment_key(shard_id, start_idx, end_idx);
        let seg_path = ObjPath::from(seg_key.as_str());
        self.store
            .put(&seg_path, Bytes::from(compressed).into())
            .await
            .map_err(|err| {
                io::Error::other(format!("upload WAL segment {seg_key} failed: {err}"))
            })?;
        state_machine
            .record_segment_uploaded(end_idx)
            .map_err(|e| io::Error::other(e.to_string()))?;

        // Step 2: Commit updated shard manifest referencing the immutable segment.
        let mut manifest = self.load_manifest(shard_id).await?;
        manifest.schema_version = 1;
        manifest.shard_id = shard_id;
        manifest.last_archived_raft_index = manifest.last_archived_raft_index.max(end_idx);
        manifest.segments.push(ArchivedSegmentMeta {
            shard_id,
            start_raft_index: start_idx,
            end_raft_index: end_idx,
            object_key: seg_key.clone(),
            entry_count: entry_count as u64,
            crc32c: crc,
            volumes_touched,
        });
        let manifest_bytes = serde_json::to_vec(&manifest)
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let manifest_key = self.manifest_key(shard_id);
        let manifest_path = ObjPath::from(manifest_key.as_str());
        self.store
            .put(&manifest_path, Bytes::from(manifest_bytes).into())
            .await
            .map_err(|err| {
                io::Error::other(format!("commit WAL manifest {manifest_key} failed: {err}"))
            })?;
        state_machine
            .record_manifest_committed(end_idx)
            .map_err(|e| io::Error::other(e.to_string()))?;

        // Step 3: ONLY AFTER segment + manifest are durably committed on OSS/R2,
        // authorize & trigger `openraft::purge_log(end_idx)`.
        if state_machine
            .authorize_purge_log(end_idx)
            .map_err(|e| io::Error::other(e.to_string()))?
        {
            raft.trigger()
                .purge_log(end_idx)
                .await
                .map_err(|e| io::Error::other(format!("raft purge_log failed: {e}")))?;
        }

        Ok(ShardArchiveReport {
            shard_id,
            archived_range: Some((start_idx, end_idx)),
            entries_archived: entry_count,
            purged_up_to: end_idx,
            segment_object_key: Some(seg_key),
        })
    }

    /// Reads all archived WAL batches for `vol_id` with `vol_lsn > after_lsn`
    /// from the shard's committed OSS/R2 manifest, skipping segments that did not
    /// touch `vol_id` and verifying CRC32C on every downloaded segment blob.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if OSS read fails or a segment fails CRC32C verification.
    pub async fn read_archived_volume_entries(
        &self,
        shard_id: u16,
        vol_id: &str,
        after_lsn: u64,
    ) -> io::Result<Vec<CommittedWalEntry>> {
        let manifest = self.load_manifest(shard_id).await?;
        let mut out = Vec::new();
        for seg in &manifest.segments {
            if !seg.volumes_touched.contains(vol_id) {
                continue;
            }
            let path = ObjPath::from(seg.object_key.as_str());
            let bytes = self
                .store
                .get(&path)
                .await
                .map_err(|err| {
                    io::Error::other(format!(
                        "read archived WAL segment {} failed: {err}",
                        seg.object_key
                    ))
                })?
                .bytes()
                .await
                .map_err(io::Error::other)?;

            let actual_crc = crc32c::crc32c(&bytes);
            if actual_crc != seg.crc32c {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "archived WAL segment {} CRC32C mismatch: expected={:#010x}, actual={:#010x}",
                        seg.object_key, seg.crc32c, actual_crc
                    ),
                ));
            }
            let raw = lz4_flex::decompress_size_prepended(&bytes).map_err(|err| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("decompress archived WAL segment failed: {err}"),
                )
            })?;
            let blob: ArchivedSegmentBlob = serde_json::from_slice(&raw)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            for entry in blob.entries {
                if entry.vol_id == vol_id && entry.vol_lsn > after_lsn {
                    entry.payload.verify_crc()?;
                    out.push(entry);
                }
            }
        }
        out.sort_by_key(|e| e.vol_lsn);
        Ok(out)
    }
}
