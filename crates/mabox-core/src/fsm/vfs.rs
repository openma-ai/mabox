//! Pure Sans-I/O Host-Managed VFS Sync-Barrier & Monotonic Fencing FSM
//! (mirrors `VfsSyncFencePipeline.tla`).
//!
//! Directly embedded by `crates/mabox-vfs/src/engine.rs` (`VfsFenceFsm` +
//! `validate_vfs_mutation` + `should_clear_staged_entry_after_flush`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use super::{PureStateMachine, StepOutcome};

/// Pure error returned by VFS fencing and sync-barrier transitions.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VfsFsmError {
    StaleFence { expected: u64, actual: u64 },
    FencedOut { expected: u64 },
    NothingStaged,
}

/// Validates a monotonic fence-token update (`incoming >= active`).
///
/// Regressive fence tokens are rejected so delayed control-plane replays can
/// never downgrade a mount's active fence or clear `fenced_out`.
///
/// # Errors
///
/// Returns [`VfsFsmError::StaleFence`] if `incoming < active`.
pub const fn validate_vfs_fence_update(active: u64, incoming: u64) -> Result<u64, VfsFsmError> {
    if incoming < active {
        return Err(VfsFsmError::StaleFence {
            expected: active,
            actual: incoming,
        });
    }
    Ok(incoming)
}

/// Validates whether a mutating VFS operation (write, flush, unlink, rename,
/// mkdir, rmdir) is permitted under the mount's current fence state.
///
/// # Errors
///
/// Returns [`VfsFsmError::FencedOut`] if the mount is fenced out, or
/// [`VfsFsmError::StaleFence`] if `incoming_fence != active_fence`.
pub const fn validate_vfs_mutation(
    fenced_out: bool,
    active_fence: u64,
    incoming_fence: u64,
) -> Result<(), VfsFsmError> {
    if fenced_out {
        return Err(VfsFsmError::FencedOut {
            expected: active_fence,
        });
    }
    if incoming_fence != active_fence {
        return Err(VfsFsmError::StaleFence {
            expected: active_fence,
            actual: incoming_fence,
        });
    }
    Ok(())
}

/// Returns `true` iff a staged `BarrierSync` entry whose sequence number was
/// `captured_seq` when snapshot-captured for upload may safely be cleared
/// after the upload finishes (only if no concurrent write bumped `current_seq`).
#[must_use]
pub const fn should_clear_staged_entry_after_flush(captured_seq: u64, current_seq: u64) -> bool {
    captured_seq == current_seq
}

// ---------------------------------------------------------------------------
// Production-Embedded VFS Mount Fence FSM (`MaboxVfsEngine`)
// ---------------------------------------------------------------------------

/// Pure mount-level monotonic fence state embedded directly inside
/// `mabox-vfs/src/engine.rs`'s `EngineState` (`INV-S7`).
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct VfsFenceState {
    pub active_fence_token: u64,
    pub max_seen_fence_token: u64,
    pub fenced_out: bool,
}

impl VfsFenceState {
    /// Creates an active (un-fenced) mount fence initialized at `active_fence_token`.
    #[must_use]
    pub const fn new(active_fence_token: u64) -> Self {
        Self {
            active_fence_token,
            max_seen_fence_token: active_fence_token,
            fenced_out: false,
        }
    }

    /// Validates that the mount is not currently fenced out.
    ///
    /// # Errors
    ///
    /// Returns [`VfsFsmError::FencedOut`] when fenced out.
    pub const fn check_active(&self) -> Result<(), VfsFsmError> {
        validate_vfs_mutation(
            self.fenced_out,
            self.active_fence_token,
            self.active_fence_token,
        )
    }

    /// Validates that the mount is not fenced out and matches `incoming_fence`.
    ///
    /// # Errors
    ///
    /// Returns [`VfsFsmError::FencedOut`] or [`VfsFsmError::StaleFence`].
    pub const fn check_token(&self, incoming_fence: u64) -> Result<(), VfsFsmError> {
        validate_vfs_mutation(self.fenced_out, self.active_fence_token, incoming_fence)
    }
}

/// Events driving [`VfsFenceFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub enum VfsFenceEvent {
    UpdateFence { new_fence: u64 },
    FenceOut,
}

/// Pure Sans-I/O mount fence FSM embedded by `mabox-vfs` (`INV-S7`).
pub struct VfsFenceFsm;

impl PureStateMachine for VfsFenceFsm {
    type State = VfsFenceState;
    type Event = VfsFenceEvent;
    type Effect = ();
    type Error = VfsFsmError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = *state;
        match *event {
            VfsFenceEvent::UpdateFence { new_fence } => {
                let updated = validate_vfs_fence_update(next.active_fence_token, new_fence)?;
                if next.fenced_out {
                    if updated <= next.active_fence_token {
                        return Err(VfsFsmError::FencedOut {
                            expected: next.active_fence_token,
                        });
                    }
                    next.fenced_out = false;
                }
                next.active_fence_token = updated;
                next.max_seen_fence_token = next.max_seen_fence_token.max(updated);
            }
            VfsFenceEvent::FenceOut => {
                next.fenced_out = true;
            }
        }
        Ok(StepOutcome {
            state: next,
            effects: Vec::new(),
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        if state.active_fence_token < state.max_seen_fence_token {
            return Err("FenceTokenMonotonic");
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Full BarrierSync Flush & Fence Verification FSM
// ---------------------------------------------------------------------------

/// Canonical pure state modeling `BarrierSync` staged writes, concurrent v2
/// writes during an in-flight flush, and monotonic fencing.
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct VfsBarrierState {
    pub active_fence: u64,
    pub max_seen_fence: u64,
    pub fenced_out: bool,
    /// Staged value and monotonic sequence per file key.
    pub staged: BTreeMap<u8, (u8, u64)>,
    /// Remote committed value per file key.
    pub remote: BTreeMap<u8, u8>,
    /// Expected latest committed-or-staged value per file key (ghost variable
    /// verifying no staged v2 write is ever silently dropped by a v1 flush).
    pub expected_latest: BTreeMap<u8, u8>,
    /// In-flight flush snapshot: `(file_key, value, captured_seq, fence_at_start)`.
    pub inflight_flush: Option<(u8, u8, u64, u64)>,
    pub next_seq: u64,
}

/// Events accepted by [`VfsFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum VfsEvent {
    StageWrite { file_key: u8, value: u8, fence: u64 },
    StartFlush { file_key: u8, fence: u64 },
    CommitInflightFlush,
    UpdateFence { new_fence: u64 },
    FenceOut,
    MutateMetadata { file_key: u8, fence: u64 },
}

/// Side effects emitted by [`VfsFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VfsEffect {
    PutRemoteObject { file_key: u8, value: u8 },
    DeleteRemoteObject { file_key: u8 },
}

/// Authoritative pure Sans-I/O VFS Sync-Barrier & Fencing FSM.
pub struct VfsFsm;

impl PureStateMachine for VfsFsm {
    type State = VfsBarrierState;
    type Event = VfsEvent;
    type Effect = VfsEffect;
    type Error = VfsFsmError;

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let mut effects = Vec::new();

        match *event {
            VfsEvent::StageWrite {
                file_key,
                value,
                fence,
            } => {
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence)?;
                next.next_seq = next.next_seq.saturating_add(1);
                next.staged.insert(file_key, (value, next.next_seq));
                next.expected_latest.insert(file_key, value);
            }
            VfsEvent::StartFlush { file_key, fence } => {
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence)?;
                if next.inflight_flush.is_some() {
                    return Err(VfsFsmError::NothingStaged);
                }
                let Some(&(value, seq)) = next.staged.get(&file_key) else {
                    return Err(VfsFsmError::NothingStaged);
                };
                next.inflight_flush = Some((file_key, value, seq, fence));
            }
            VfsEvent::CommitInflightFlush => {
                let Some((file_key, value, captured_seq, fence_at_start)) =
                    next.inflight_flush.take()
                else {
                    return Err(VfsFsmError::NothingStaged);
                };
                // Re-check fence BEFORE mutating remote store (prevents fenced flush write).
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence_at_start)?;
                next.remote.insert(file_key, value);
                effects.push(VfsEffect::PutRemoteObject { file_key, value });
                // Only clear staged entry if NO concurrent v2 write bumped the seq!
                if let Some(&(_, current_seq)) = next.staged.get(&file_key)
                    && should_clear_staged_entry_after_flush(captured_seq, current_seq)
                {
                    next.staged.remove(&file_key);
                }
            }
            VfsEvent::UpdateFence { new_fence } => {
                let cur_fence = VfsFenceState {
                    active_fence_token: next.active_fence,
                    max_seen_fence_token: next.max_seen_fence,
                    fenced_out: next.fenced_out,
                };
                let updated =
                    VfsFenceFsm::step(&cur_fence, &VfsFenceEvent::UpdateFence { new_fence })?.state;
                next.active_fence = updated.active_fence_token;
                next.max_seen_fence = updated.max_seen_fence_token;
                next.fenced_out = updated.fenced_out;
            }
            VfsEvent::FenceOut => {
                next.fenced_out = true;
            }
            VfsEvent::MutateMetadata { file_key, fence } => {
                validate_vfs_mutation(next.fenced_out, next.active_fence, fence)?;
                next.staged.remove(&file_key);
                next.remote.remove(&file_key);
                next.expected_latest.remove(&file_key);
                effects.push(VfsEffect::DeleteRemoteObject { file_key });
            }
        }

        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        // 1. Fence monotonicity: active_fence must never drop below max_seen_fence.
        if state.active_fence < state.max_seen_fence {
            return Err("FenceTokenMonotonic");
        }
        // 2. Sequence-checked BarrierSync flush: an in-flight flush's captured_seq
        //    never exceeds `next_seq`.
        if let Some((_, _, captured_seq, _)) = state.inflight_flush
            && captured_seq > state.next_seq
        {
            return Err("InflightSeqBounded");
        }
        // 3. NoBarrierFlushClobbersV2: for every live key, either the latest
        //    written value is still safely staged OR it has reached remote!
        for (&k, &expected) in &state.expected_latest {
            let visible = state
                .staged
                .get(&k)
                .map(|(v, _)| *v)
                .or_else(|| state.remote.get(&k).copied());
            if visible != Some(expected) {
                return Err("NoBarrierFlushClobbersV2");
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Tenant-Isolated Read Cache Auth & Bounded LRU Eviction FSM (`INV-SEC1`)
// ---------------------------------------------------------------------------

/// Normalizes a bucket authorization scope prefix:
/// - blank / slash-only -> `""` (bucket-root authorization)
/// - non-empty -> `"<trimmed>/"` (prefix-scoped authorization, never matching siblings)
#[must_use]
pub fn normalize_cache_scope_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

/// Returns `true` iff an authorized normalized `scope_prefix` (`""` or `"dir/"`)
/// covers `object_key_or_prefix`.
///
/// Bucket-root queries (`""` or `"/"`) require exact bucket-root authorization
/// (`scope_prefix == ""`), while prefix scopes `"public/"` match `"public"` and
/// `"public/..."` without ever matching sibling prefixes such as `"public2/..."`.
#[must_use]
pub fn is_cache_scope_prefix_match(scope_prefix: &str, object_key_or_prefix: &str) -> bool {
    if object_key_or_prefix.trim().trim_matches('/').is_empty() {
        return scope_prefix.is_empty();
    }
    if scope_prefix.is_empty() {
        return true;
    }
    let norm_key = object_key_or_prefix.trim().trim_start_matches('/');
    norm_key.starts_with(scope_prefix) || norm_key == scope_prefix.trim_end_matches('/')
}

/// Returns `true` iff a cached metadata / negative-dentry entry is still fresh
/// under an explicit TTL (`ttl_ns == 0` always bypasses cached metadata).
#[must_use]
pub const fn is_metadata_cache_fresh(elapsed_ns: u128, ttl_ns: u128) -> bool {
    ttl_ns > 0 && elapsed_ns <= ttl_ns
}

/// Pure Sans-I/O per-tenant bucket/prefix authorization table embedded in
/// `mabox-vfs/src/cache.rs`'s `TenantReadCache` (`INV-SEC1`).
#[derive(Clone, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TenantScopeAuthTable {
    scopes: BTreeSet<(String, String, String, String)>,
}

impl TenantScopeAuthTable {
    /// Records verified backend authorization for `(tenant_id, endpoint_hash, bucket, prefix)`.
    pub fn authorize_prefix(
        &mut self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        prefix: &str,
    ) {
        let norm_prefix = normalize_cache_scope_prefix(prefix);
        self.scopes.insert((
            tenant_id.to_owned(),
            endpoint_hash.to_owned(),
            bucket.to_owned(),
            norm_prefix,
        ));
    }

    /// Returns `true` iff `tenant_id` holds verified authorization covering
    /// `object_key_or_prefix` inside `(endpoint_hash, bucket)`.
    #[must_use]
    pub fn is_authorized(
        &self,
        tenant_id: &str,
        endpoint_hash: &str,
        bucket: &str,
        object_key_or_prefix: &str,
    ) -> bool {
        self.scopes.iter().any(|(t, ep, b, scope_prefix)| {
            t == tenant_id
                && ep == endpoint_hash
                && b == bucket
                && is_cache_scope_prefix_match(scope_prefix, object_key_or_prefix)
        })
    }
}

/// Pure Sans-I/O bounded-capacity LRU chunk index embedded in
/// `mabox-vfs/src/cache.rs`'s `TenantReadCache`.
///
/// Guarantees exact disk-byte accounting, strict bijection between tracked
/// chunks and the LRU queue (preventing zombie LRU entries on out-of-band file
/// removal), and bounded disk usage whenever more than one chunk is cached.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct TenantChunkLruState<K: Ord> {
    pub max_disk_bytes: u64,
    pub sizes: BTreeMap<K, u64>,
    pub lru: VecDeque<K>,
    pub total_disk_bytes: u64,
}

impl<K: Ord + Clone> TenantChunkLruState<K> {
    /// Creates an empty chunk LRU index bounded by `max_disk_bytes`.
    #[must_use]
    pub const fn new(max_disk_bytes: u64) -> Self {
        Self {
            max_disk_bytes,
            sizes: BTreeMap::new(),
            lru: VecDeque::new(),
            total_disk_bytes: 0,
        }
    }

    /// Inserts or refreshes `key` with `size_bytes`, updates its MRU position,
    /// and evicts oldest chunks in LRU order until `total_disk_bytes <= max_disk_bytes`
    /// or only one chunk remains. Returns the evicted keys in eviction order.
    pub fn put(&mut self, key: K, size_bytes: u64) -> Vec<K> {
        if let Some(prev_size) = self.sizes.insert(key.clone(), size_bytes) {
            self.total_disk_bytes = self.total_disk_bytes.saturating_sub(prev_size);
        }
        self.total_disk_bytes = self.total_disk_bytes.saturating_add(size_bytes);
        if let Some(pos) = self.lru.iter().position(|k| k == &key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key);

        let mut evicted = Vec::new();
        while self.total_disk_bytes > self.max_disk_bytes && self.sizes.len() > 1 {
            let Some(oldest) = self.lru.pop_front() else {
                break;
            };
            if let Some(old_size) = self.sizes.remove(&oldest) {
                self.total_disk_bytes = self.total_disk_bytes.saturating_sub(old_size);
                evicted.push(oldest);
            }
        }
        evicted
    }

    /// Moves an existing `key` to the MRU tail, returning `true` iff present.
    pub fn touch(&mut self, key: &K) -> bool {
        if !self.sizes.contains_key(key) {
            return false;
        }
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        self.lru.push_back(key.clone());
        true
    }

    /// Atomically removes `key` from both `sizes` and `lru`, updating
    /// `total_disk_bytes` cleanly with zero dangling LRU entries.
    pub fn remove(&mut self, key: &K) -> Option<u64> {
        let removed_size = self.sizes.remove(key)?;
        self.total_disk_bytes = self.total_disk_bytes.saturating_sub(removed_size);
        if let Some(pos) = self.lru.iter().position(|k| k == key) {
            self.lru.remove(pos);
        }
        Some(removed_size)
    }

    /// Verifies exact disk-byte accounting, LRU bijection, and bounded capacity.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on accounting or queue corruption.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        let expected: u64 = self
            .sizes
            .values()
            .copied()
            .fold(0_u64, u64::saturating_add);
        if self.total_disk_bytes != expected {
            return Err("ExactDiskByteAccounting");
        }
        if self.lru.len() != self.sizes.len() {
            return Err("LruLengthMatchesChunks");
        }
        if self.lru.iter().any(|k| !self.sizes.contains_key(k)) {
            return Err("LruContainsOnlyTrackedChunks");
        }
        let unique: BTreeSet<&K> = self.lru.iter().collect();
        if unique.len() != self.lru.len() {
            return Err("LruHasNoDuplicates");
        }
        if self.sizes.len() > 1 && self.total_disk_bytes > self.max_disk_bytes {
            return Err("BoundedDiskCapacity");
        }
        Ok(())
    }
}

/// Input event driving [`TenantChunkLruFsm`].
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum TenantChunkLruEvent<K> {
    Put { key: K, size_bytes: u64 },
    Touch(K),
    Remove(K),
}

/// Declarative side-effect emitted by [`TenantChunkLruFsm`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TenantChunkLruEffect<K> {
    EvictDiskFile(K),
    Touched(bool),
    Removed(bool),
}

/// Pure Sans-I/O bounded-capacity LRU chunk cache state machine.
pub struct TenantChunkLruFsm<K>(std::marker::PhantomData<K>);

impl<K> PureStateMachine for TenantChunkLruFsm<K>
where
    K: Clone + Eq + Ord + std::hash::Hash + std::fmt::Debug,
{
    type State = TenantChunkLruState<K>;
    type Event = TenantChunkLruEvent<K>;
    type Effect = TenantChunkLruEffect<K>;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let effects = match event {
            TenantChunkLruEvent::Put { key, size_bytes } => next
                .put(key.clone(), *size_bytes)
                .into_iter()
                .map(TenantChunkLruEffect::EvictDiskFile)
                .collect(),
            TenantChunkLruEvent::Touch(key) => vec![TenantChunkLruEffect::Touched(next.touch(key))],
            TenantChunkLruEvent::Remove(key) => {
                vec![TenantChunkLruEffect::Removed(next.remove(key).is_some())]
            }
        };
        Ok(StepOutcome {
            state: next,
            effects,
        })
    }

    fn check_invariants(state: &Self::State) -> Result<(), &'static str> {
        state.check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        TenantChunkLruEffect, TenantChunkLruEvent, TenantChunkLruFsm, TenantChunkLruState,
        TenantScopeAuthTable, VfsBarrierState, VfsEffect, VfsEvent, VfsFenceEvent, VfsFenceFsm,
        VfsFenceState, VfsFsm, VfsFsmError, is_cache_scope_prefix_match, is_metadata_cache_fresh,
        normalize_cache_scope_prefix, should_clear_staged_entry_after_flush,
        validate_vfs_fence_update, validate_vfs_mutation,
    };
    use crate::fsm::{PureStateMachine, bfs_verify};

    #[test]
    fn exhaustive_bfs_vfs_fence_fsm_preserves_monotonicity() {
        let report = bfs_verify::<VfsFenceFsm, _>(
            VfsFenceState::new(1),
            |s| {
                let mut acts = vec![
                    VfsFenceEvent::FenceOut,
                    VfsFenceEvent::UpdateFence {
                        new_fence: s.active_fence_token.saturating_sub(1),
                    },
                    VfsFenceEvent::UpdateFence {
                        new_fence: s.active_fence_token,
                    },
                ];
                if s.active_fence_token < 3 {
                    acts.push(VfsFenceEvent::UpdateFence {
                        new_fence: s.active_fence_token + 1,
                    });
                }
                acts
            },
            128,
        )
        .expect("VfsFenceFsm must preserve FenceTokenMonotonic");
        assert!(!report.truncated);
        assert_eq!(report.states_explored, 6);
    }

    #[test]
    fn exhaustive_bfs_proves_vfs_barrier_flush_and_monotonic_fencing() {
        let init = VfsBarrierState {
            active_fence: 1,
            max_seen_fence: 1,
            ..VfsBarrierState::default()
        };

        let report = bfs_verify::<VfsFsm, _>(
            init,
            |s| {
                let mut acts = vec![
                    VfsEvent::StageWrite {
                        file_key: 1,
                        value: 1,
                        fence: s.active_fence,
                    },
                    VfsEvent::StageWrite {
                        file_key: 1,
                        value: 2,
                        fence: s.active_fence,
                    },
                    VfsEvent::StartFlush {
                        file_key: 1,
                        fence: s.active_fence,
                    },
                    VfsEvent::CommitInflightFlush,
                    VfsEvent::FenceOut,
                    VfsEvent::MutateMetadata {
                        file_key: 1,
                        fence: s.active_fence,
                    },
                    // Attempt stale fence downgrade (must always be rejected).
                    VfsEvent::UpdateFence {
                        new_fence: s.active_fence.saturating_sub(1),
                    },
                ];
                if s.active_fence < 2 {
                    acts.push(VfsEvent::UpdateFence {
                        new_fence: s.active_fence + 1,
                    });
                }
                acts
            },
            2_500,
        )
        .expect("VfsFsm must preserve barrier-flush and fence invariants");

        assert!(report.states_explored >= 100);
        assert!(report.transitions_checked >= 500);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn concurrent_v2_write_during_flush_survives_v1_commit_and_fence_blocks_stale_flush() {
        // Direct VfsFenceState / VfsFenceFsm boundaries and anti-vacuity.
        let f0 = VfsFenceState::new(5);
        assert_eq!(f0.check_active(), Ok(()));
        assert_eq!(f0.check_token(5), Ok(()));
        assert_eq!(
            f0.check_token(4),
            Err(VfsFsmError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        // Same token while active succeeds without lowering max_seen.
        let f_same = VfsFenceFsm::step(&f0, &VfsFenceEvent::UpdateFence { new_fence: 5 })
            .unwrap()
            .state;
        assert_eq!(f_same.active_fence_token, 5);
        assert_eq!(f_same.max_seen_fence_token, 5);
        // Advancing while active updates both active and max_seen.
        let f_adv = VfsFenceFsm::step(&f0, &VfsFenceEvent::UpdateFence { new_fence: 6 })
            .unwrap()
            .state;
        assert_eq!(f_adv.active_fence_token, 6);
        assert_eq!(f_adv.max_seen_fence_token, 6);
        // FenceOut rejects active/token checks and same-token unfence; strictly newer token unfences.
        let f_out = VfsFenceFsm::step(&f_adv, &VfsFenceEvent::FenceOut)
            .unwrap()
            .state;
        assert_eq!(
            f_out.check_active(),
            Err(VfsFsmError::FencedOut { expected: 6 })
        );
        assert_eq!(
            f_out.check_token(6),
            Err(VfsFsmError::FencedOut { expected: 6 })
        );
        assert_eq!(
            VfsFenceFsm::step(&f_out, &VfsFenceEvent::UpdateFence { new_fence: 6 }),
            Err(VfsFsmError::FencedOut { expected: 6 })
        );
        assert_eq!(
            VfsFenceFsm::step(&f_out, &VfsFenceEvent::UpdateFence { new_fence: 5 }),
            Err(VfsFsmError::StaleFence {
                expected: 6,
                actual: 5,
            })
        );
        let f_unfenced = VfsFenceFsm::step(&f_out, &VfsFenceEvent::UpdateFence { new_fence: 7 })
            .unwrap()
            .state;
        assert!(!f_unfenced.fenced_out);
        assert_eq!(f_unfenced.active_fence_token, 7);
        assert_eq!(f_unfenced.max_seen_fence_token, 7);
        assert!(VfsFenceFsm::check_invariants(&f_unfenced).is_ok());
        let mut bad_fence = f_unfenced;
        bad_fence.active_fence_token = 6;
        assert!(VfsFenceFsm::check_invariants(&bad_fence).is_err());

        // Direct validate_vfs_mutation & validate_vfs_fence_update boundary tests.
        assert_eq!(validate_vfs_fence_update(5, 5), Ok(5));
        assert_eq!(
            validate_vfs_fence_update(5, 4),
            Err(VfsFsmError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        assert_eq!(validate_vfs_mutation(false, 5, 5), Ok(()));
        assert_eq!(
            validate_vfs_mutation(false, 5, 4),
            Err(VfsFsmError::StaleFence {
                expected: 5,
                actual: 4,
            })
        );
        assert_eq!(
            validate_vfs_mutation(true, 5, 5),
            Err(VfsFsmError::FencedOut { expected: 5 })
        );
        assert!(should_clear_staged_entry_after_flush(3, 3));
        assert!(!should_clear_staged_entry_after_flush(3, 4));

        // VfsFsm barrier flush + v2 survival + metadata delete + anti-vacuity invariants.
        let s0 = VfsBarrierState {
            active_fence: 5,
            max_seen_fence: 5,
            ..VfsBarrierState::default()
        };
        assert_eq!(
            VfsFsm::step(
                &s0,
                &VfsEvent::StartFlush {
                    file_key: 1,
                    fence: 5
                }
            ),
            Err(VfsFsmError::NothingStaged)
        );
        assert_eq!(
            VfsFsm::step(&s0, &VfsEvent::CommitInflightFlush),
            Err(VfsFsmError::NothingStaged)
        );
        let s1 = VfsFsm::step(
            &s0,
            &VfsEvent::StageWrite {
                file_key: 1,
                value: 10,
                fence: 5,
            },
        )
        .expect("stage v1")
        .state;
        let s2 = VfsFsm::step(
            &s1,
            &VfsEvent::StartFlush {
                file_key: 1,
                fence: 5,
            },
        )
        .expect("start flush v1")
        .state;
        // Starting a second overlapping flush while one is in flight is rejected.
        assert_eq!(
            VfsFsm::step(
                &s2,
                &VfsEvent::StartFlush {
                    file_key: 1,
                    fence: 5
                }
            ),
            Err(VfsFsmError::NothingStaged)
        );
        // Concurrent v2 write arrives while v1 is uploading!
        let s3 = VfsFsm::step(
            &s2,
            &VfsEvent::StageWrite {
                file_key: 1,
                value: 20,
                fence: 5,
            },
        )
        .expect("stage v2")
        .state;
        let s4_out = VfsFsm::step(&s3, &VfsEvent::CommitInflightFlush).expect("commit v1");
        assert_eq!(
            s4_out.effects,
            vec![VfsEffect::PutRemoteObject {
                file_key: 1,
                value: 10,
            }]
        );
        let s4 = s4_out.state;
        assert_eq!(s4.remote.get(&1), Some(&10));
        // v2 MUST still remain staged!
        assert_eq!(s4.staged.get(&1).map(|(v, _)| *v), Some(20));

        // Clean flush with no concurrent write clears staged entry.
        let s4_flush = VfsFsm::step(
            &s4,
            &VfsEvent::StartFlush {
                file_key: 1,
                fence: 5,
            },
        )
        .unwrap()
        .state;
        let s4_committed = VfsFsm::step(&s4_flush, &VfsEvent::CommitInflightFlush)
            .unwrap()
            .state;
        assert!(s4_committed.staged.is_empty());
        assert_eq!(s4_committed.remote.get(&1), Some(&20));

        // MutateMetadata deletes key and emits DeleteRemoteObject.
        let del_out = VfsFsm::step(
            &s4_committed,
            &VfsEvent::MutateMetadata {
                file_key: 1,
                fence: 5,
            },
        )
        .unwrap();
        assert_eq!(
            del_out.effects,
            vec![VfsEffect::DeleteRemoteObject { file_key: 1 }]
        );
        assert!(del_out.state.remote.is_empty());
        assert!(del_out.state.expected_latest.is_empty());

        // Fenced-out mount MUST reject in-flight flush commit and regressive/same fence update.
        let s5 = VfsFsm::step(
            &s4,
            &VfsEvent::StartFlush {
                file_key: 1,
                fence: 5,
            },
        )
        .expect("start flush v2")
        .state;
        let s6 = VfsFsm::step(&s5, &VfsEvent::FenceOut)
            .expect("fence out")
            .state;
        assert_eq!(
            VfsFsm::step(&s6, &VfsEvent::CommitInflightFlush),
            Err(VfsFsmError::FencedOut { expected: 5 })
        );
        let s7 = VfsFsm::step(&s6, &VfsEvent::UpdateFence { new_fence: 6 })
            .expect("unfence on newer token")
            .state;
        assert!(!s7.fenced_out);
        assert_eq!(s7.active_fence, 6);
        assert_eq!(s7.max_seen_fence, 6);

        // Anti-vacuity checks on VfsFsm::check_invariants.
        assert!(VfsFsm::check_invariants(&s4).is_ok());

        let mut bad_mono = s4.clone();
        bad_mono.active_fence = 4;
        assert!(VfsFsm::check_invariants(&bad_mono).is_err());

        let mut bad_seq = s5;
        bad_seq.inflight_flush = Some((1, 20, bad_seq.next_seq + 1, 5));
        assert!(VfsFsm::check_invariants(&bad_seq).is_err());

        let mut bad_clobber = s4;
        bad_clobber.staged.remove(&1);
        assert!(VfsFsm::check_invariants(&bad_clobber).is_err());
    }

    #[test]
    fn tenant_scope_auth_table_and_metadata_ttl_enforced() {
        assert_eq!(normalize_cache_scope_prefix(""), "");
        assert_eq!(normalize_cache_scope_prefix(" / "), "");
        assert_eq!(normalize_cache_scope_prefix("/public/"), "public/");
        assert_eq!(normalize_cache_scope_prefix("a/b"), "a/b/");

        assert!(is_cache_scope_prefix_match("", ""));
        assert!(is_cache_scope_prefix_match("", "any/key"));
        assert!(!is_cache_scope_prefix_match("public/", ""));
        assert!(!is_cache_scope_prefix_match("public/", "/"));
        assert!(is_cache_scope_prefix_match("public/", "public"));
        assert!(is_cache_scope_prefix_match("public/", "/public/file.txt"));
        assert!(!is_cache_scope_prefix_match("public/", "public2/file.txt"));
        assert!(!is_cache_scope_prefix_match("public/", "secret/file.txt"));

        let mut auth = TenantScopeAuthTable::default();
        auth.authorize_prefix("t1", "ep1", "b1", "public");
        assert!(auth.is_authorized("t1", "ep1", "b1", "public/a.txt"));
        assert!(auth.is_authorized("t1", "ep1", "b1", "public"));
        assert!(!auth.is_authorized("t1", "ep1", "b1", "public2/a.txt"));
        assert!(!auth.is_authorized("t1", "ep1", "b1", ""));
        assert!(!auth.is_authorized("t2", "ep1", "b1", "public/a.txt"));
        assert!(!auth.is_authorized("t1", "ep2", "b1", "public/a.txt"));
        assert!(!auth.is_authorized("t1", "ep1", "b2", "public/a.txt"));

        auth.authorize_prefix("t1", "ep1", "b1", "");
        assert!(auth.is_authorized("t1", "ep1", "b1", ""));
        assert!(auth.is_authorized("t1", "ep1", "b1", "secret/a.txt"));

        assert!(!is_metadata_cache_fresh(0, 0));
        assert!(is_metadata_cache_fresh(10, 10));
        assert!(is_metadata_cache_fresh(9, 10));
        assert!(!is_metadata_cache_fresh(11, 10));
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn exhaustive_bfs_tenant_chunk_lru_fsm_and_anti_vacuity() {
        let initial = TenantChunkLruState::<u8>::new(12);
        let report = bfs_verify::<TenantChunkLruFsm<u8>, _>(
            initial.clone(),
            |_s| {
                vec![
                    TenantChunkLruEvent::Put {
                        key: 1,
                        size_bytes: 4,
                    },
                    TenantChunkLruEvent::Put {
                        key: 2,
                        size_bytes: 6,
                    },
                    TenantChunkLruEvent::Put {
                        key: 3,
                        size_bytes: 8,
                    },
                    TenantChunkLruEvent::Touch(1),
                    TenantChunkLruEvent::Touch(2),
                    TenantChunkLruEvent::Remove(1),
                    TenantChunkLruEvent::Remove(2),
                ]
            },
            256,
        )
        .expect("TenantChunkLruFsm must preserve all accounting and LRU invariants");
        assert!(!report.truncated);
        assert!(report.states_explored >= 8);

        // Touch reorders LRU so k2 becomes oldest and gets evicted before k1.
        let s1 = TenantChunkLruFsm::step(
            &initial,
            &TenantChunkLruEvent::Put {
                key: 1,
                size_bytes: 6,
            },
        )
        .unwrap();
        assert_eq!(s1.effects, Vec::new());
        let s2 = TenantChunkLruFsm::step(
            &s1.state,
            &TenantChunkLruEvent::Put {
                key: 2,
                size_bytes: 6,
            },
        )
        .unwrap();
        assert_eq!(s2.state.total_disk_bytes, 12);
        let touched = TenantChunkLruFsm::step(&s2.state, &TenantChunkLruEvent::Touch(1)).unwrap();
        assert_eq!(touched.effects, vec![TenantChunkLruEffect::Touched(true)]);
        let touched_miss =
            TenantChunkLruFsm::step(&touched.state, &TenantChunkLruEvent::Touch(99)).unwrap();
        assert_eq!(
            touched_miss.effects,
            vec![TenantChunkLruEffect::Touched(false)]
        );
        let s3 = TenantChunkLruFsm::step(
            &touched.state,
            &TenantChunkLruEvent::Put {
                key: 3,
                size_bytes: 6,
            },
        )
        .unwrap();
        assert_eq!(s3.effects, vec![TenantChunkLruEffect::EvictDiskFile(2)]);
        assert_eq!(s3.state.total_disk_bytes, 12);
        assert!(s3.state.sizes.contains_key(&1));
        assert!(!s3.state.sizes.contains_key(&2));
        assert!(s3.state.sizes.contains_key(&3));

        // Overwriting an existing key updates total_disk_bytes accurately and moves it to MRU.
        let overwritten = TenantChunkLruFsm::step(
            &s3.state,
            &TenantChunkLruEvent::Put {
                key: 1,
                size_bytes: 4,
            },
        )
        .unwrap();
        assert_eq!(overwritten.effects, Vec::new());
        assert_eq!(overwritten.state.total_disk_bytes, 10);
        assert_eq!(overwritten.state.lru.back(), Some(&1));

        // Remove cleans both sizes and lru; removing absent key reports Removed(false).
        let removed =
            TenantChunkLruFsm::step(&overwritten.state, &TenantChunkLruEvent::Remove(3)).unwrap();
        assert_eq!(removed.effects, vec![TenantChunkLruEffect::Removed(true)]);
        assert_eq!(removed.state.total_disk_bytes, 4);
        assert_eq!(removed.state.lru.len(), 1);
        let removed_miss =
            TenantChunkLruFsm::step(&removed.state, &TenantChunkLruEvent::Remove(99)).unwrap();
        assert_eq!(
            removed_miss.effects,
            vec![TenantChunkLruEffect::Removed(false)]
        );

        // Single chunk exceeding max_disk_bytes is retained without panic.
        let oversized = TenantChunkLruFsm::step(
            &initial,
            &TenantChunkLruEvent::Put {
                key: 1,
                size_bytes: 20,
            },
        )
        .unwrap();
        assert_eq!(oversized.effects, Vec::new());
        assert!(TenantChunkLruFsm::check_invariants(&oversized.state).is_ok());

        // Anti-vacuity checks on all 5 invariants.
        let mut bad_bytes = s3.state.clone();
        bad_bytes.total_disk_bytes = 999;
        assert_eq!(
            TenantChunkLruFsm::check_invariants(&bad_bytes),
            Err("ExactDiskByteAccounting")
        );

        let mut bad_len = s3.state.clone();
        bad_len.lru.pop_front();
        assert_eq!(
            TenantChunkLruFsm::check_invariants(&bad_len),
            Err("LruLengthMatchesChunks")
        );

        let mut bad_member = s3.state.clone();
        bad_member.lru.pop_front();
        bad_member.lru.push_back(77);
        assert_eq!(
            TenantChunkLruFsm::check_invariants(&bad_member),
            Err("LruContainsOnlyTrackedChunks")
        );

        let mut bad_dup = s3.state.clone();
        bad_dup.lru.pop_front();
        bad_dup.lru.push_back(3);
        assert_eq!(
            TenantChunkLruFsm::check_invariants(&bad_dup),
            Err("LruHasNoDuplicates")
        );

        let mut bad_cap = s3.state;
        bad_cap.max_disk_bytes = 10;
        assert_eq!(
            TenantChunkLruFsm::check_invariants(&bad_cap),
            Err("BoundedDiskCapacity")
        );
    }
}
