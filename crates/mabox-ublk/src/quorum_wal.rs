//! `mabox-ublk` synchronous `REQ_OP_FLUSH / FUA` integration with `mabox-wal`
//! 2-of-3 `NVMe` Quorum WAL and `RPO = 0` host-failover tail replay (Issue #121,
//! `INV-S19`, `INV-L6`).
//!
//! Wraps any [`CowBlockDevice`] (including [`crate::LazyCowRootfsDevice`]):
//! - `write_at` / `discard` apply to the local `CoW` overlay and track every dirty
//!   4 KiB block (with pre-mutation block snapshot for XOR+LZ4 delta framing).
//! - `flush()` (triggered by Linux `UBLK_IO_OP_FLUSH` AND `UBLK_IO_OP_WRITE | UBLK_IO_F_FUA`)
//!   submits all dirty blocks since the prior `durable_lsn` in strict monotonic
//!   order to the volume's fixed `openraft` shard via [`mabox_wal::SyncWalClient`],
//!   acknowledging the guest strictly after 2-of-3 `NVMe` quorum commit.
//! - Delegates every writer phase transition (`Active -> NeedsReconcile -> Active | FencedOut`)
//!   to [`mabox_core::fsm::persistence::QuorumWalWriterFsm`].

use std::collections::BTreeMap;
use std::io;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use mabox_core::fsm::PureStateMachine;
use mabox_core::fsm::persistence::{
    BlockDurabilityMode, QuorumWalFsmError, QuorumWalWriterEffect, QuorumWalWriterEvent,
    QuorumWalWriterFsm, QuorumWalWriterState, WalWriterPhase,
};
use mabox_core::invariant;
use mabox_wal::{
    BlockDeltaOp, SyncWalClient, WAL_BLOCK_BYTES, WalBatchPayload, WalClientError,
    apply_block_delta, encode_block_delta,
};

use crate::rootfs::{COW_BLOCK_BYTES, CowBlockDevice};

/// Configuration for attaching a [`QuorumWalCowBlockDevice`].
#[derive(Clone, Debug)]
pub struct QuorumWalDeviceConfig {
    /// Stable volume identifier deterministically routed to a fixed `mabox-wal` shard.
    pub vol_id: String,
    /// Durability mode (`QuorumWal` replicates on `flush()`; `LocalNvme` bypasses WAL).
    pub durability: BlockDurabilityMode,
    /// Initial volume fencing epoch (starts at `1`; advanced on failover takeover).
    pub initial_epoch: u64,
    /// Last durable volume LSN already reflected in the attached baseline disk.
    pub initial_durable_lsn: u64,
    /// Whether to also call `inner.flush()` (`fdatasync` on local `cow.overlay`)
    /// after 2-of-3 Quorum WAL commit. Defaults to `false` to avoid double-fsync
    /// latency while preserving `RPO = 0` via the 2-of-3 `NVMe` Quorum WAL.
    pub sync_local_overlay: bool,
}

impl QuorumWalDeviceConfig {
    /// Creates a `QuorumWal` configuration for `vol_id` starting at epoch 1, LSN 0.
    #[must_use]
    pub fn new(vol_id: impl Into<String>) -> Self {
        Self {
            vol_id: vol_id.into(),
            durability: BlockDurabilityMode::QuorumWal,
            initial_epoch: 1,
            initial_durable_lsn: 0,
            sync_local_overlay: false,
        }
    }
}

/// Telemetry snapshot for [`QuorumWalCowBlockDevice`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct QuorumWalDeviceStats {
    pub epoch: u64,
    pub durable_lsn: u64,
    pub phase: WalWriterPhase,
    pub pending_dirty_blocks: usize,
    pub quorum_flushes_total: u64,
    pub quorum_blocks_replicated: u64,
    pub quorum_compressed_bytes: u64,
    pub fenced_rejections_total: u64,
}

#[derive(Clone, Debug)]
enum PendingBlockMutation {
    Dirty { prior_block: Option<Vec<u8>> },
    Discarded,
}

struct DirtyTracker {
    writer: QuorumWalWriterState,
    /// Dirty 4 KiB blocks written or discarded since `writer.durable_lsn`.
    /// Ordered by `block_index` for deterministic prefix framing.
    pending_ops: BTreeMap<u64, PendingBlockMutation>,
}

/// [`CowBlockDevice`] adapter that turns local `CoW` overlay `REQ_OP_FLUSH / FUA`
/// barriers into `< 1 ms`, `RPO = 0` 2-of-3 `NVMe` Quorum WAL commits.
pub struct QuorumWalCowBlockDevice<B: CowBlockDevice> {
    inner: B,
    vol_id: String,
    durability: BlockDurabilityMode,
    sync_local_overlay: bool,
    client: SyncWalClient,
    tracker: Mutex<DirtyTracker>,
    quorum_flushes_total: AtomicU64,
    quorum_blocks_replicated: AtomicU64,
    quorum_compressed_bytes: AtomicU64,
    fenced_rejections_total: AtomicU64,
}

impl<B: CowBlockDevice> QuorumWalCowBlockDevice<B> {
    /// Wraps `inner` with synchronous `mabox-wal` replication.
    #[must_use]
    pub fn new(inner: B, client: SyncWalClient, config: QuorumWalDeviceConfig) -> Self {
        let writer = QuorumWalWriterState::new(config.initial_epoch, config.initial_durable_lsn);
        invariant!(QuorumWalWriterFsm::check_invariants(&writer).is_ok());
        Self {
            inner,
            vol_id: config.vol_id,
            durability: config.durability,
            sync_local_overlay: config.sync_local_overlay,
            client,
            tracker: Mutex::new(DirtyTracker {
                writer,
                pending_ops: BTreeMap::new(),
            }),
            quorum_flushes_total: AtomicU64::new(0),
            quorum_blocks_replicated: AtomicU64::new(0),
            quorum_compressed_bytes: AtomicU64::new(0),
            fenced_rejections_total: AtomicU64::new(0),
        }
    }

    /// Performs an atomic `RPO = 0` host failover takeover into `inner`:
    /// 1. Submits `FenceVolume(vol_id, E + 1)` directly to `mabox-wal` (permanently
    ///    fencing the previous host inside `openraft::apply()`).
    /// 2. Reads all committed batches strictly after `baseline_lsn` (stitching OSS
    ///    archived shard segments + unarchived Raft tail) in strict `vol_lsn` order.
    /// 3. Replays every XOR+LZ4 write and discard onto `inner`.
    /// 4. Returns a live [`QuorumWalCowBlockDevice`] bound to `(new_epoch, last_vol_lsn)`.
    ///
    /// # Errors
    ///
    /// Returns an I/O error if fencing, tail retrieval, LZ4 decoding, or overlay
    /// replay fails.
    pub fn recover_and_attach(
        inner: B,
        client: SyncWalClient,
        vol_id: impl Into<String>,
        baseline_lsn: u64,
        include_archived: bool,
    ) -> io::Result<(Self, usize)> {
        let vol_id = vol_id.into();
        let tail = client
            .fence_and_read_tail(&vol_id, baseline_lsn, include_archived)
            .map_err(|err| io::Error::other(format!("QuorumWal takeover failed: {err}")))?;

        let replayed_batches = tail.entries.len();
        let logical = inner.logical_bytes();
        let block_bytes_u64 = COW_BLOCK_BYTES as u64;
        let mut block_buf = vec![0_u8; WAL_BLOCK_BYTES];

        for entry in &tail.entries {
            entry.payload.verify_crc()?;
            for op in &entry.payload.ops {
                match op {
                    BlockDeltaOp::WriteLz4 {
                        block_index,
                        is_xor,
                        ..
                    } => {
                        let offset = block_index.saturating_mul(block_bytes_u64);
                        if offset >= logical {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!(
                                    "WAL replay block {block_index} offset {offset} >= logical {logical}"
                                ),
                            ));
                        }
                        let valid_len = usize::try_from((logical - offset).min(block_bytes_u64))
                            .unwrap_or(WAL_BLOCK_BYTES);
                        block_buf.fill(0);
                        if *is_xor {
                            inner.read_at(offset, &mut block_buf[..valid_len])?;
                        }
                        apply_block_delta(op, &mut block_buf)?;
                        inner.write_at(offset, &block_buf[..valid_len])?;
                    }
                    BlockDeltaOp::Discard { block_index } => {
                        let offset = block_index.saturating_mul(block_bytes_u64);
                        if offset < logical {
                            let valid_len = (logical - offset).min(block_bytes_u64);
                            inner.discard(offset, valid_len)?;
                        }
                    }
                }
            }
        }
        inner.flush()?;

        let cfg = QuorumWalDeviceConfig {
            vol_id,
            durability: BlockDurabilityMode::QuorumWal,
            initial_epoch: tail.new_epoch,
            initial_durable_lsn: tail.last_vol_lsn,
            sync_local_overlay: false,
        };
        Ok((Self::new(inner, client, cfg), replayed_batches))
    }

    /// Reference to the wrapped [`CowBlockDevice`].
    #[must_use]
    pub const fn inner(&self) -> &B {
        &self.inner
    }

    /// Returns a diagnostic snapshot of replication & fencing state.
    #[must_use]
    pub fn stats(&self) -> QuorumWalDeviceStats {
        let guard = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        QuorumWalDeviceStats {
            epoch: guard.writer.epoch,
            durable_lsn: guard.writer.durable_lsn,
            phase: guard.writer.phase,
            pending_dirty_blocks: guard.pending_ops.len(),
            quorum_flushes_total: self.quorum_flushes_total.load(Ordering::Relaxed),
            quorum_blocks_replicated: self.quorum_blocks_replicated.load(Ordering::Relaxed),
            quorum_compressed_bytes: self.quorum_compressed_bytes.load(Ordering::Relaxed),
            fenced_rejections_total: self.fenced_rejections_total.load(Ordering::Relaxed),
        }
    }

    fn read_full_block(&self, block_index: u64) -> io::Result<Vec<u8>> {
        let logical = self.inner.logical_bytes();
        let block_bytes_u64 = COW_BLOCK_BYTES as u64;
        let offset = block_index.saturating_mul(block_bytes_u64);
        let mut buf = vec![0_u8; WAL_BLOCK_BYTES];
        if offset < logical {
            let valid_len =
                usize::try_from((logical - offset).min(block_bytes_u64)).unwrap_or(WAL_BLOCK_BYTES);
            self.inner.read_at(offset, &mut buf[..valid_len])?;
        }
        Ok(buf)
    }

    fn reconcile_if_needed(&self, guard: &mut DirtyTracker) -> io::Result<()> {
        if guard.writer.phase == WalWriterPhase::FencedOut {
            self.fenced_rejections_total.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "volume {} is fenced out at epoch {}",
                    self.vol_id, guard.writer.epoch
                ),
            ));
        }
        if guard.writer.phase != WalWriterPhase::NeedsReconcile {
            return Ok(());
        }

        let auth = self
            .client
            .get_volume_state(&self.vol_id)
            .map_err(|err| io::Error::other(format!("QuorumWal reconcile failed: {err}")))?;
        let step = QuorumWalWriterFsm::step(
            &guard.writer,
            &QuorumWalWriterEvent::ReconcileObserved {
                raft_epoch: auth.current_epoch,
                raft_vol_lsn: auth.last_vol_lsn,
            },
        )
        .map_err(|err| io::Error::other(err.to_string()))?;
        invariant!(QuorumWalWriterFsm::check_invariants(&step.state).is_ok());
        guard.writer = step.state;
        if guard.writer.phase == WalWriterPhase::FencedOut {
            self.fenced_rejections_total.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "volume {} fenced during reconcile (local_epoch={}, raft_epoch={})",
                    self.vol_id, guard.writer.epoch, auth.current_epoch
                ),
            ));
        }
        Ok(())
    }
}

impl<B: CowBlockDevice> CowBlockDevice for QuorumWalCowBlockDevice<B> {
    fn logical_bytes(&self) -> u64 {
        self.inner.logical_bytes()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_at(offset, buf)
    }

    fn write_at(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        if self.durability == BlockDurabilityMode::LocalNvme || data.is_empty() {
            return self.inner.write_at(offset, data);
        }

        let mut guard = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.writer.phase == WalWriterPhase::FencedOut {
            self.fenced_rejections_total.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "volume {} is fenced out; write rejected fail-closed",
                    self.vol_id
                ),
            ));
        }

        let logical = self.inner.logical_bytes();
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "write offset overflow"))?;
        if end > logical {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "write exceeds logical device capacity",
            ));
        }

        let block_bytes_u64 = COW_BLOCK_BYTES as u64;
        let first_block = offset / block_bytes_u64;
        let last_block = (end - 1) / block_bytes_u64;

        // Snapshot prior block image ONLY on the first write since the last durable LSN
        // so XOR delta encodes `final_block_at_flush ^ last_durable_block_image`.
        for blk in first_block..=last_block {
            if !guard.pending_ops.contains_key(&blk) {
                let prior = self.read_full_block(blk)?;
                guard.pending_ops.insert(
                    blk,
                    PendingBlockMutation::Dirty {
                        prior_block: Some(prior),
                    },
                );
            } else if matches!(
                guard.pending_ops.get(&blk),
                Some(PendingBlockMutation::Discarded)
            ) {
                guard
                    .pending_ops
                    .insert(blk, PendingBlockMutation::Dirty { prior_block: None });
            }
        }

        self.inner.write_at(offset, data)?;
        Ok(())
    }

    fn flush(&self) -> io::Result<()> {
        if self.durability == BlockDurabilityMode::LocalNvme {
            return self.inner.flush();
        }

        let mut guard = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.reconcile_if_needed(&mut guard)?;

        if guard.pending_ops.is_empty() {
            if self.sync_local_overlay {
                self.inner.flush()?;
            }
            return Ok(());
        }

        // Build deterministic ordered XOR+LZ4 delta batch covering EVERY dirty block
        // since the previous `durable_lsn` (Invariant #3: Strict Write-Order Prefix Consistency).
        let mut ops = Vec::with_capacity(guard.pending_ops.len());
        for (&block_index, mutation) in &guard.pending_ops {
            match mutation {
                PendingBlockMutation::Dirty { prior_block } => {
                    let current = self.read_full_block(block_index)?;
                    let delta = encode_block_delta(block_index, prior_block.as_deref(), &current)?;
                    ops.push(delta);
                }
                PendingBlockMutation::Discarded => {
                    ops.push(BlockDeltaOp::Discard { block_index });
                }
            }
        }
        let block_count = ops.len() as u64;
        let payload = WalBatchPayload::new(ops);
        let compressed_len = payload.compressed_bytes() as u64;

        // Transition writer to `NeedsReconcile` BEFORE issuing the mutating Raft RPC
        // (CAS / Ambiguous safety rule from `formal/ilvm/quorum_wal.ilvm`).
        let begin = QuorumWalWriterFsm::step(&guard.writer, &QuorumWalWriterEvent::BeginFlush)
            .map_err(|err| io::Error::other(err.to_string()))?;
        invariant!(QuorumWalWriterFsm::check_invariants(&begin.state).is_ok());
        guard.writer = begin.state;

        let (epoch, next_lsn) = begin
            .effects
            .into_iter()
            .find_map(|eff| match eff {
                QuorumWalWriterEffect::SubmitAppend { epoch, next_lsn } => Some((epoch, next_lsn)),
                _ => None,
            })
            .ok_or_else(|| io::Error::other("QuorumWalWriterFsm did not emit SubmitAppend"))?;

        match self
            .client
            .append_batch(&self.vol_id, epoch, next_lsn, payload)
        {
            Ok((_outcome, _raft_idx)) => {
                let done = QuorumWalWriterFsm::step(
                    &guard.writer,
                    &QuorumWalWriterEvent::AppendCommitted { lsn: next_lsn },
                )
                .map_err(|err| io::Error::other(err.to_string()))?;
                invariant!(QuorumWalWriterFsm::check_invariants(&done.state).is_ok());
                guard.writer = done.state;
                guard.pending_ops.clear();

                if self.sync_local_overlay {
                    self.inner.flush()?;
                }

                self.quorum_flushes_total.fetch_add(1, Ordering::Relaxed);
                self.quorum_blocks_replicated
                    .fetch_add(block_count, Ordering::Relaxed);
                self.quorum_compressed_bytes
                    .fetch_add(compressed_len, Ordering::Relaxed);
                Ok(())
            }
            Err(WalClientError::FsmRejected(QuorumWalFsmError::StaleEpoch {
                current_epoch,
                provided_epoch,
            })) => {
                let fenced =
                    QuorumWalWriterFsm::step(&guard.writer, &QuorumWalWriterEvent::AppendFenced)
                        .map_err(|err| io::Error::other(err.to_string()))?;
                invariant!(QuorumWalWriterFsm::check_invariants(&fenced.state).is_ok());
                guard.writer = fenced.state;
                self.fenced_rejections_total.fetch_add(1, Ordering::Relaxed);
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "volume {} fenced by takeover (provided_epoch={provided_epoch}, raft_epoch={current_epoch})",
                        self.vol_id
                    ),
                ))
            }
            Err(err) => {
                let amb = QuorumWalWriterFsm::step(
                    &guard.writer,
                    &QuorumWalWriterEvent::AppendAmbiguousOrFailed,
                )
                .map_err(|e| io::Error::other(e.to_string()))?;
                invariant!(QuorumWalWriterFsm::check_invariants(&amb.state).is_ok());
                guard.writer = amb.state;
                Err(io::Error::other(format!(
                    "QuorumWal flush commit failed for {}: {err}",
                    self.vol_id
                )))
            }
        }
    }

    fn discard(&self, offset: u64, len: u64) -> io::Result<()> {
        if self.durability == BlockDurabilityMode::LocalNvme || len == 0 {
            return self.inner.discard(offset, len);
        }

        let mut guard = self
            .tracker
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.writer.phase == WalWriterPhase::FencedOut {
            self.fenced_rejections_total.fetch_add(1, Ordering::Relaxed);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "volume {} is fenced out; discard rejected fail-closed",
                    self.vol_id
                ),
            ));
        }

        let logical = self.inner.logical_bytes();
        let end = offset.checked_add(len).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "discard offset overflow")
        })?;
        if end > logical {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "discard exceeds logical device capacity",
            ));
        }

        let block_bytes_u64 = COW_BLOCK_BYTES as u64;
        let first_block = offset / block_bytes_u64;
        let last_block = (end - 1) / block_bytes_u64;

        for blk in first_block..=last_block {
            let blk_start = blk.saturating_mul(block_bytes_u64);
            let blk_end = blk_start.saturating_add(block_bytes_u64).min(logical);
            let full_cover = offset <= blk_start && end >= blk_end;
            if full_cover {
                guard
                    .pending_ops
                    .insert(blk, PendingBlockMutation::Discarded);
            } else if let std::collections::btree_map::Entry::Vacant(entry) =
                guard.pending_ops.entry(blk)
            {
                let prior = self.read_full_block(blk)?;
                entry.insert(PendingBlockMutation::Dirty {
                    prior_block: Some(prior),
                });
            }
        }

        self.inner.discard(offset, len)?;
        Ok(())
    }
}
