//! Pure Sans-I/O Tenant-Isolated VFS Read Cache Auth & Bounded LRU Eviction FSM
//! (`mabox-vfs/src/cache.rs`, `INV-SEC1`).

use std::cmp::Ordering as CmpOrdering;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{Hash, Hasher};

use crate::fsm::{PureStateMachine, StepOutcome};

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

#[derive(Clone, Debug)]
struct LruNode<K> {
    key: K,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Slab-backed intrusive doubly-linked LRU queue with an index map for
/// `O(log N)` lookup + `O(1)` in-place unlink/relink (zero `O(N)` scans or
/// shifts, zero `unsafe`).
///
/// Equality, ordering, and hashing are defined strictly over the canonical LRU
/// sequence from oldest (`front`) to newest (`back`) so exhaustive BFS model
/// checkers (`bfs_verify`) explore the exact same finite state space regardless
/// of internal slab slot allocation history.
#[derive(Clone, Debug)]
pub struct IndexedLruQueue<K: Ord> {
    nodes: Vec<Option<LruNode<K>>>,
    free_slots: Vec<usize>,
    positions: BTreeMap<K, usize>,
    head: Option<usize>,
    tail: Option<usize>,
    len: usize,
}

/// Forward iterator from oldest (LRU front) to newest (MRU back) over an
/// [`IndexedLruQueue`].
pub struct IndexedLruIter<'a, K: Ord> {
    nodes: &'a [Option<LruNode<K>>],
    current: Option<usize>,
    remaining: usize,
}

impl<'a, K: Ord> Iterator for IndexedLruIter<'a, K> {
    type Item = &'a K;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let idx = self.current?;
        let node = self.nodes.get(idx)?.as_ref()?;
        self.current = node.next;
        self.remaining -= 1;
        Some(&node.key)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<K: Ord> ExactSizeIterator for IndexedLruIter<'_, K> {}

impl<K: Ord> Default for IndexedLruQueue<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Ord> IndexedLruQueue<K> {
    /// Creates an empty LRU queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            nodes: Vec::new(),
            free_slots: Vec::new(),
            positions: BTreeMap::new(),
            head: None,
            tail: None,
            len: 0,
        }
    }

    /// Number of entries currently in the queue.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` iff the queue contains zero entries.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the oldest (LRU) key without removing it.
    #[must_use]
    pub fn front(&self) -> Option<&K> {
        let idx = self.head?;
        self.nodes.get(idx)?.as_ref().map(|node| &node.key)
    }

    /// Returns the newest (MRU) key without removing it.
    #[must_use]
    pub fn back(&self) -> Option<&K> {
        let idx = self.tail?;
        self.nodes.get(idx)?.as_ref().map(|node| &node.key)
    }

    /// Iterates keys from oldest (LRU front) to newest (MRU back).
    #[must_use]
    pub fn iter(&self) -> IndexedLruIter<'_, K> {
        IndexedLruIter {
            nodes: &self.nodes,
            current: self.head,
            remaining: self.len,
        }
    }

    fn unlink_slot(&mut self, idx: usize) -> Option<K> {
        let node = self.nodes.get_mut(idx)?.take()?;
        if let Some(prev_idx) = node.prev {
            if let Some(prev) = self.nodes[prev_idx].as_mut() {
                prev.next = node.next;
            }
        } else {
            self.head = node.next;
        }
        if let Some(next_idx) = node.next {
            if let Some(next) = self.nodes[next_idx].as_mut() {
                next.prev = node.prev;
            }
        } else {
            self.tail = node.prev;
        }
        self.len = self.len.saturating_sub(1);
        self.free_slots.push(idx);
        Some(node.key)
    }

    fn alloc_tail_slot(&mut self, key: K) -> usize {
        let idx = if let Some(slot) = self.free_slots.pop() {
            slot
        } else {
            let slot = self.nodes.len();
            self.nodes.push(None);
            slot
        };
        let prev = self.tail;
        self.nodes[idx] = Some(LruNode {
            key,
            prev,
            next: None,
        });
        if let Some(prev_idx) = prev {
            if let Some(prev_node) = self.nodes[prev_idx].as_mut() {
                prev_node.next = Some(idx);
            }
        } else {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        self.len = self.len.saturating_add(1);
        idx
    }

    /// Appends `key` to the MRU tail in `O(log N)` index + `O(1)` list time.
    pub fn push_back(&mut self, key: K)
    where
        K: Clone,
    {
        let idx = self.alloc_tail_slot(key.clone());
        self.positions.insert(key, idx);
    }

    /// Removes and returns the oldest (LRU front) key in `O(log N)` index + `O(1)` list time.
    pub fn pop_front(&mut self) -> Option<K> {
        let head_idx = self.head?;
        let key = self.unlink_slot(head_idx)?;
        if self.positions.get(&key).copied() == Some(head_idx) {
            self.positions.remove(&key);
        }
        Some(key)
    }

    /// Promotes an existing `key` to the MRU tail in-place without reallocating
    /// or cloning `key`. Returns `true` iff `key` was present in the queue.
    pub fn move_to_back(&mut self, key: &K) -> bool {
        let Some(&idx) = self.positions.get(key) else {
            return false;
        };
        if self.tail == Some(idx) {
            return true;
        }
        let Some((prev, next)) = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .map(|n| (n.prev, n.next))
        else {
            self.positions.remove(key);
            return false;
        };
        if let Some(prev_idx) = prev {
            if let Some(prev_node) = self.nodes[prev_idx].as_mut() {
                prev_node.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(next_idx) = next
            && let Some(next_node) = self.nodes[next_idx].as_mut()
        {
            next_node.prev = prev;
        }
        let old_tail = self.tail;
        if let Some(tail_idx) = old_tail
            && let Some(tail_node) = self.nodes[tail_idx].as_mut()
        {
            tail_node.next = Some(idx);
        }
        if let Some(node) = self.nodes[idx].as_mut() {
            node.prev = old_tail;
            node.next = None;
        }
        if self.head.is_none() {
            self.head = Some(idx);
        }
        self.tail = Some(idx);
        true
    }

    /// Returns `true` iff `key` is currently present in the queue in `O(log N)`.
    #[must_use]
    pub fn contains(&self, key: &K) -> bool {
        self.positions.contains_key(key)
    }

    /// Promotes `key` to the MRU tail if present, or appends it to the MRU tail if absent.
    pub fn touch_or_push_back(&mut self, key: K)
    where
        K: Clone,
    {
        if !self.move_to_back(&key) {
            self.push_back(key);
        }
    }

    /// Removes `key` from the queue in `O(log N)` index + `O(1)` list time.
    pub fn remove_key(&mut self, key: &K) -> bool {
        let Some(idx) = self.positions.remove(key) else {
            return false;
        };
        self.unlink_slot(idx).is_some()
    }
}

impl<'a, K: Ord> IntoIterator for &'a IndexedLruQueue<K> {
    type Item = &'a K;
    type IntoIter = IndexedLruIter<'a, K>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

impl<K: Ord + PartialEq> PartialEq for IndexedLruQueue<K> {
    fn eq(&self, other: &Self) -> bool {
        self.len == other.len && self.iter().eq(other.iter())
    }
}

impl<K: Ord + Eq> Eq for IndexedLruQueue<K> {}

impl<K: Ord> PartialOrd for IndexedLruQueue<K> {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl<K: Ord> Ord for IndexedLruQueue<K> {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        self.iter().cmp(other.iter())
    }
}

impl<K: Ord + Hash> Hash for IndexedLruQueue<K> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.len.hash(state);
        for key in self {
            key.hash(state);
        }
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
    pub lru: IndexedLruQueue<K>,
    pub total_disk_bytes: u64,
}

impl<K: Ord + Clone> TenantChunkLruState<K> {
    /// Creates an empty chunk LRU index bounded by `max_disk_bytes`.
    #[must_use]
    pub const fn new(max_disk_bytes: u64) -> Self {
        Self {
            max_disk_bytes,
            sizes: BTreeMap::new(),
            lru: IndexedLruQueue::new(),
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
        if !self.lru.move_to_back(&key) {
            self.lru.push_back(key);
        }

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
        if !self.lru.move_to_back(key) {
            self.lru.push_back(key.clone());
        }
        true
    }

    /// Atomically removes `key` from both `sizes` and `lru`, updating
    /// `total_disk_bytes` cleanly with zero dangling LRU entries.
    pub fn remove(&mut self, key: &K) -> Option<u64> {
        let removed_size = self.sizes.remove(key)?;
        self.total_disk_bytes = self.total_disk_bytes.saturating_sub(removed_size);
        let _ = self.lru.remove_key(key);
        Some(removed_size)
    }

    /// Evicts oldest chunks in LRU order until `total_disk_bytes <= target_max_bytes`
    /// (or the cache becomes empty). Returns the evicted keys in eviction order.
    pub fn evict_to_limit(&mut self, target_max_bytes: u64) -> Vec<K> {
        let mut evicted = Vec::new();
        while self.total_disk_bytes > target_max_bytes {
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

    /// Updates `max_disk_bytes` and evicts oldest chunks if needed so
    /// `BoundedDiskCapacity` holds whenever more than one chunk is cached.
    pub fn set_max_disk_bytes(&mut self, max_disk_bytes: u64) -> Vec<K> {
        self.max_disk_bytes = max_disk_bytes;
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
    EvictToLimit(u64),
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
            TenantChunkLruEvent::EvictToLimit(limit) => next
                .evict_to_limit(*limit)
                .into_iter()
                .map(TenantChunkLruEffect::EvictDiskFile)
                .collect(),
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

// ---------------------------------------------------------------------------
// Unified Host NVMe Cache Pool Accounting & Reclaim Plan FSM (Issue #85)
// ---------------------------------------------------------------------------

/// Cache consumer sharing one unified host `NVMe` byte ceiling across VM layers,
/// memory chunks, OCI layers, and `mabox-vfs` 256 KiB read chunks.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NvmeCacheDomain {
    /// `mabox-storage::LayerStore` hot/warm/peer-range CAS blobs.
    LayerStore,
    /// `mabox-vfs::TenantReadCache` 256 KiB tenant-isolated read chunks.
    VfsChunks,
    /// Shared host-side unpacked/lazy OCI image cache.
    OciLayers,
}

/// Pure Sans-I/O unified host `NVMe` cache pool accounting state (`INV-S3`).
///
/// Tracks exact bytes occupied by every host cache domain under one shared
/// `total_capacity_bytes` ceiling so idle domains leave zero stranded headroom
/// while active domains trigger deterministic cross-domain reclaim plans.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct NvmeCachePoolState {
    pub total_capacity_bytes: u64,
    pub domain_bytes: BTreeMap<NvmeCacheDomain, u64>,
    pub total_used_bytes: u64,
    /// Protected per-domain minimum floor percentage (`0..=30%`) preventing
    /// cross-domain wipe ping-pong under mixed LayerStore/VFS/OCI traffic (Issue #145).
    pub min_domain_floor_pct: u8,
}

impl NvmeCachePoolState {
    /// Creates an empty unified host `NVMe` cache pool state with ceiling
    /// `total_capacity_bytes`.
    #[must_use]
    pub const fn new(total_capacity_bytes: u64) -> Self {
        Self {
            total_capacity_bytes,
            domain_bytes: BTreeMap::new(),
            total_used_bytes: 0,
            min_domain_floor_pct: 0,
        }
    }

    /// Configures the protected per-domain minimum floor percentage (clamped to `0..=30%`).
    #[must_use]
    pub fn with_min_domain_floor_pct(mut self, floor_pct: u8) -> Self {
        self.min_domain_floor_pct = floor_pct.min(crate::fsm::node::MAX_NVME_DOMAIN_MIN_FLOOR_PCT);
        self
    }

    /// Returns the protected minimum byte floor for each peer cache domain.
    #[must_use]
    pub fn domain_min_floor_bytes(&self) -> u64 {
        let clamped = u128::from(
            self.min_domain_floor_pct
                .min(crate::fsm::node::MAX_NVME_DOMAIN_MIN_FLOOR_PCT),
        );
        let prod = u128::from(self.total_capacity_bytes).saturating_mul(clamped) / 100;
        u64::try_from(prod).unwrap_or(u64::MAX)
    }

    /// Returns the bytes currently accounted to `domain`.
    #[must_use]
    pub fn domain_used(&self, domain: NvmeCacheDomain) -> u64 {
        self.domain_bytes.get(&domain).copied().unwrap_or(0)
    }

    /// Returns the bytes currently accounted to all domains other than `domain`.
    #[must_use]
    pub fn other_domains_used(&self, domain: NvmeCacheDomain) -> u64 {
        self.total_used_bytes
            .saturating_sub(self.domain_used(domain))
    }

    /// Returns the remaining shared capacity ceiling available to `domain`
    /// given current usage of all other domains.
    #[must_use]
    pub fn effective_limit_for(&self, domain: NvmeCacheDomain) -> u64 {
        self.total_capacity_bytes
            .saturating_sub(self.other_domains_used(domain))
    }

    /// Returns the number of bytes exceeding `total_capacity_bytes` (`0` when within budget).
    #[must_use]
    pub const fn excess_bytes(&self) -> u64 {
        self.total_used_bytes
            .saturating_sub(self.total_capacity_bytes)
    }

    /// Updates `domain`'s tracked byte usage and returns the deterministic
    /// cross-domain reclaim plan `Vec<(NvmeCacheDomain, bytes_to_reclaim)>`
    /// targeting other domains first whenever `total_used_bytes > total_capacity_bytes`.
    pub fn set_domain_bytes(
        &mut self,
        domain: NvmeCacheDomain,
        bytes: u64,
    ) -> Vec<(NvmeCacheDomain, u64)> {
        let prev = self.domain_used(domain);
        if bytes == 0 {
            self.domain_bytes.remove(&domain);
        } else {
            self.domain_bytes.insert(domain, bytes);
        }
        self.total_used_bytes = self
            .total_used_bytes
            .saturating_sub(prev)
            .saturating_add(bytes);
        self.reclaim_plan(domain)
    }

    /// Computes a deterministic reclaim plan targeting domains other than
    /// `active_domain` in descending usage order (ties broken by domain order)
    /// to eliminate `excess_bytes()`, respecting `min_domain_floor_pct` first
    /// so active bursts never wipe peer caches to zero unless unavoidable.
    #[must_use]
    pub fn reclaim_plan(&self, active_domain: NvmeCacheDomain) -> Vec<(NvmeCacheDomain, u64)> {
        let mut deficit = self.excess_bytes();
        if deficit == 0 {
            return Vec::new();
        }
        let mut peers: Vec<(NvmeCacheDomain, u64)> = self
            .domain_bytes
            .iter()
            .filter_map(|(&d, &used)| (d != active_domain && used > 0).then_some((d, used)))
            .collect();
        peers.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
        let floor_bytes = self.domain_min_floor_bytes();
        let mut plan = Vec::new();
        for (peer_domain, used) in peers {
            if deficit == 0 {
                break;
            }
            let reclaimable = used.saturating_sub(floor_bytes);
            let take = reclaimable.min(deficit);
            if take > 0 {
                plan.push((peer_domain, take));
                deficit = deficit.saturating_sub(take);
            }
        }
        plan
    }

    /// Verifies exact total byte conservation and absence of zero-byte zombie entries.
    ///
    /// # Errors
    ///
    /// Returns the violated invariant name on accounting corruption.
    pub fn check_invariants(&self) -> Result<(), &'static str> {
        if self.domain_bytes.values().any(|&v| v == 0) {
            return Err("NoZeroByteDomainEntries");
        }
        let expected = self
            .domain_bytes
            .values()
            .copied()
            .fold(0_u64, u64::saturating_add);
        if self.total_used_bytes != expected {
            return Err("ExactUnifiedNvmeByteAccounting");
        }
        Ok(())
    }
}

/// Input event driving [`NvmeCachePoolFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum NvmeCachePoolEvent {
    SetDomainBytes { domain: NvmeCacheDomain, bytes: u64 },
    SetTotalCapacity(u64),
}

/// Declarative reclaim effect emitted by [`NvmeCachePoolFsm`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NvmeCachePoolEffect {
    ReclaimDomain { domain: NvmeCacheDomain, bytes: u64 },
}

/// Pure Sans-I/O unified host `NVMe` cache budget state machine.
pub struct NvmeCachePoolFsm;

impl PureStateMachine for NvmeCachePoolFsm {
    type State = NvmeCachePoolState;
    type Event = NvmeCachePoolEvent;
    type Effect = NvmeCachePoolEffect;
    type Error = ();

    fn step(
        state: &Self::State,
        event: &Self::Event,
    ) -> Result<StepOutcome<Self::State, Self::Effect>, Self::Error> {
        let mut next = state.clone();
        let effects = match *event {
            NvmeCachePoolEvent::SetDomainBytes { domain, bytes } => next
                .set_domain_bytes(domain, bytes)
                .into_iter()
                .map(|(target, amount)| NvmeCachePoolEffect::ReclaimDomain {
                    domain: target,
                    bytes: amount,
                })
                .collect(),
            NvmeCachePoolEvent::SetTotalCapacity(cap) => {
                next.total_capacity_bytes = cap;
                Vec::new()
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
    use super::*;
    use crate::fsm::{PureStateMachine, bfs_verify};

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
                    TenantChunkLruEvent::EvictToLimit(4),
                    TenantChunkLruEvent::EvictToLimit(0),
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

    #[test]
    fn exhaustive_bfs_nvme_cache_pool_fsm_and_anti_vacuity() {
        let initial = NvmeCachePoolState::new(10);
        let report = bfs_verify::<NvmeCachePoolFsm, _>(
            initial.clone(),
            |_s| {
                vec![
                    NvmeCachePoolEvent::SetDomainBytes {
                        domain: NvmeCacheDomain::LayerStore,
                        bytes: 0,
                    },
                    NvmeCachePoolEvent::SetDomainBytes {
                        domain: NvmeCacheDomain::LayerStore,
                        bytes: 6,
                    },
                    NvmeCachePoolEvent::SetDomainBytes {
                        domain: NvmeCacheDomain::VfsChunks,
                        bytes: 0,
                    },
                    NvmeCachePoolEvent::SetDomainBytes {
                        domain: NvmeCacheDomain::VfsChunks,
                        bytes: 6,
                    },
                    NvmeCachePoolEvent::SetDomainBytes {
                        domain: NvmeCacheDomain::OciLayers,
                        bytes: 4,
                    },
                    NvmeCachePoolEvent::SetTotalCapacity(10),
                ]
            },
            256,
        )
        .expect("NvmeCachePoolFsm must conserve exact unified byte accounting");
        assert!(!report.truncated);
        assert!(report.states_explored >= 8);

        let s1 = NvmeCachePoolFsm::step(
            &initial,
            &NvmeCachePoolEvent::SetDomainBytes {
                domain: NvmeCacheDomain::LayerStore,
                bytes: 8,
            },
        )
        .unwrap();
        assert_eq!(s1.effects, Vec::new());
        assert_eq!(s1.state.effective_limit_for(NvmeCacheDomain::VfsChunks), 2);

        let s2 = NvmeCachePoolFsm::step(
            &s1.state,
            &NvmeCachePoolEvent::SetDomainBytes {
                domain: NvmeCacheDomain::VfsChunks,
                bytes: 5,
            },
        )
        .unwrap();
        assert_eq!(
            s2.effects,
            vec![NvmeCachePoolEffect::ReclaimDomain {
                domain: NvmeCacheDomain::LayerStore,
                bytes: 3,
            }]
        );
        assert_eq!(s2.state.total_used_bytes, 13);
        assert_eq!(s2.state.excess_bytes(), 3);

        // Anti-vacuity checks.
        let mut bad_total = s2.state.clone();
        bad_total.total_used_bytes = 999;
        assert_eq!(
            NvmeCachePoolFsm::check_invariants(&bad_total),
            Err("ExactUnifiedNvmeByteAccounting")
        );

        let mut bad_zero = s2.state;
        bad_zero.domain_bytes.insert(NvmeCacheDomain::OciLayers, 0);
        assert_eq!(
            NvmeCachePoolFsm::check_invariants(&bad_zero),
            Err("NoZeroByteDomainEntries")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn indexed_lru_queue_and_tenant_limit_edge_cases() {
        fn hash_of<T: Hash>(value: &T) -> u64 {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            value.hash(&mut hasher);
            hasher.finish()
        }

        let mut q = IndexedLruQueue::<u8>::new();
        assert!(q.is_empty());
        assert_eq!(q.front(), None);
        assert_eq!(q.iter().size_hint(), (0, Some(0)));

        q.push_back(10);
        q.push_back(20);
        q.push_back(30);
        assert!(!q.is_empty());
        assert_eq!(q.front(), Some(&10));

        // Verify exact size_hint() decrements by 1 on every next() step.
        let mut it = q.iter();
        assert_eq!(it.size_hint(), (3, Some(3)));
        assert_eq!(it.next(), Some(&10));
        assert_eq!(it.size_hint(), (2, Some(2)));
        assert_eq!(it.next(), Some(&20));
        assert_eq!(it.size_hint(), (1, Some(1)));
        assert_eq!(it.next(), Some(&30));
        assert_eq!(it.size_hint(), (0, Some(0)));
        assert_eq!(it.next(), None);

        // pop_front() removes the position index entry for unique keys.
        assert_eq!(q.pop_front(), Some(10));
        assert!(!q.contains(&10));
        assert_eq!(q.front(), Some(&20));
        assert_eq!(q.pop_front(), Some(20));
        assert_eq!(q.pop_front(), Some(30));
        assert!(q.is_empty());
        assert_eq!(q.front(), None);

        // When duplicate entries exist in the slab, pop_front() preserves the newer position.
        let mut dup = IndexedLruQueue::<u8>::new();
        dup.push_back(10);
        dup.push_back(20);
        dup.push_back(10);
        assert_eq!(dup.pop_front(), Some(10));
        assert!(dup.contains(&10));

        // Canonical PartialEq, PartialOrd, Ord, and Hash across distinct slab histories.
        let mut q12_a = IndexedLruQueue::<u8>::new();
        q12_a.push_back(1);
        q12_a.push_back(2);

        let mut q12_b = IndexedLruQueue::<u8>::new();
        q12_b.push_back(99);
        q12_b.push_back(1);
        q12_b.push_back(2);
        assert_eq!(q12_b.pop_front(), Some(99));

        let mut q21 = IndexedLruQueue::<u8>::new();
        q21.push_back(2);
        q21.push_back(1);

        let mut q1 = IndexedLruQueue::<u8>::new();
        q1.push_back(1);

        assert_eq!(q12_a, q12_b);
        assert_ne!(q12_a, q21);
        assert_ne!(q12_a, q1);
        assert_eq!(q12_a.partial_cmp(&q12_b), Some(CmpOrdering::Equal));
        assert_eq!(q12_a.partial_cmp(&q21), Some(CmpOrdering::Less));
        assert_eq!(q21.partial_cmp(&q12_a), Some(CmpOrdering::Greater));
        assert_eq!(hash_of(&q12_a), hash_of(&q12_b));
        assert_ne!(hash_of(&q12_a), hash_of(&q21));

        // TenantChunkLruState::evict_to_limit boundary conditions (<, ==, >).
        let mut lru = TenantChunkLruState::<u8>::new(20);
        lru.put(1, 4);
        lru.put(2, 4);
        lru.put(3, 4);
        assert_eq!(lru.total_disk_bytes, 12);
        assert_eq!(lru.evict_to_limit(20), Vec::<u8>::new());
        assert_eq!(lru.total_disk_bytes, 12);
        assert_eq!(lru.evict_to_limit(12), Vec::<u8>::new());
        assert_eq!(lru.total_disk_bytes, 12);
        assert_eq!(lru.evict_to_limit(8), vec![1]);
        assert_eq!(lru.total_disk_bytes, 8);
        assert_eq!(lru.evict_to_limit(0), vec![2, 3]);
        assert_eq!(lru.total_disk_bytes, 0);

        // TenantChunkLruState::set_max_disk_bytes boundary conditions on both bytes and len > 1.
        let mut single = TenantChunkLruState::<u8>::new(20);
        single.put(1, 10);
        assert_eq!(single.set_max_disk_bytes(5), Vec::<u8>::new());
        assert_eq!(single.max_disk_bytes, 5);
        assert_eq!(single.sizes.len(), 1);
        assert_eq!(single.total_disk_bytes, 10);

        let mut pair = TenantChunkLruState::<u8>::new(20);
        pair.put(1, 4);
        pair.put(2, 6);
        assert_eq!(pair.set_max_disk_bytes(20), Vec::<u8>::new());
        assert_eq!(pair.sizes.len(), 2);
        assert_eq!(pair.set_max_disk_bytes(10), Vec::<u8>::new());
        assert_eq!(pair.sizes.len(), 2);
        assert_eq!(pair.set_max_disk_bytes(6), vec![1]);
        assert_eq!(pair.sizes.len(), 1);
        assert_eq!(pair.total_disk_bytes, 6);

        let mut triple = TenantChunkLruState::<u8>::new(20);
        triple.put(1, 4);
        triple.put(2, 4);
        triple.put(3, 4);
        assert_eq!(triple.set_max_disk_bytes(2), vec![1, 2]);
        assert_eq!(triple.sizes.len(), 1);
        assert_eq!(triple.total_disk_bytes, 4);
        assert!(triple.sizes.contains_key(&3));

        // NvmeCachePoolState::reclaim_plan excludes active_domain even when it is the
        // largest domain, and excludes zero-byte peer entries even when deficit remains.
        let mut pool = NvmeCachePoolState::new(5);
        pool.set_domain_bytes(NvmeCacheDomain::LayerStore, 2);
        let plan = pool.set_domain_bytes(NvmeCacheDomain::VfsChunks, 10);
        assert_eq!(plan, vec![(NvmeCacheDomain::LayerStore, 2)]);

        pool.domain_bytes.insert(NvmeCacheDomain::OciLayers, 0);
        let plan_with_zero_peer = pool.reclaim_plan(NvmeCacheDomain::VfsChunks);
        assert_eq!(plan_with_zero_peer, vec![(NvmeCacheDomain::LayerStore, 2)]);

        // Protected per-domain minimum floor prevents cross-domain wipe ping-pong (Issue #145).
        let mut floored = NvmeCachePoolState::new(1_000).with_min_domain_floor_pct(20);
        assert_eq!(floored.domain_min_floor_bytes(), 200);
        floored.set_domain_bytes(NvmeCacheDomain::LayerStore, 500);
        floored.set_domain_bytes(NvmeCacheDomain::OciLayers, 150);
        // VfsChunks bursts to 900 -> total 1550, excess 550:
        // LayerStore can only shed 500 - 200 = 300 (preserving its 200 floor),
        // and OciLayers (150 <= 200 floor) sheds 0!
        let floor_plan = floored.set_domain_bytes(NvmeCacheDomain::VfsChunks, 900);
        assert_eq!(floor_plan, vec![(NvmeCacheDomain::LayerStore, 300)]);

        // Floor percentage > MAX_NVME_DOMAIN_MIN_FLOOR_PCT (30%) clamps cleanly to 30%.
        let clamped = NvmeCachePoolState::new(1_000).with_min_domain_floor_pct(95);
        assert_eq!(clamped.min_domain_floor_pct, 30);
        assert_eq!(clamped.domain_min_floor_bytes(), 300);
        let max_cap = NvmeCachePoolState::new(u64::MAX).with_min_domain_floor_pct(15);
        assert!(max_cap.domain_min_floor_bytes() > 0);
    }
}
