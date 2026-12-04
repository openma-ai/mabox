//! Bounded, scan-resistant caches for immutable data and derived metadata.

use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, RandomState};
use std::sync::Mutex;

/// A four-row count-min sketch with packed 4-bit counters and a Bloom doorkeeper.
///
/// A first access sets a bit in the doorkeeper. Subsequent accesses increment
/// saturating counters. Periodic halving lets new hot keys supersede old ones.
#[derive(Clone, Debug)]
pub struct FrequencySketch {
    hasher: RandomState,
    counters: Vec<u8>,
    doorkeeper: Vec<u64>,
    width: usize,
    samples: usize,
    sample_limit: usize,
}

impl FrequencySketch {
    /// Sizes the sketch for the expected working set. Each row uses at most
    /// 65,536 counters, the addressable range of one 16-bit hash lane.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let width = capacity.clamp(16, 1 << 16).next_power_of_two();
        Self {
            hasher: RandomState::new(),
            counters: vec![0; 2 * width],
            doorkeeper: vec![0; (4 * width).div_ceil(64)],
            width,
            samples: 0,
            sample_limit: 10 * width,
        }
    }

    /// Records one access, whether the key was found in the cache or missed.
    pub fn record<Q: Hash + ?Sized>(&mut self, key: &Q) {
        if self.samples == self.sample_limit {
            for byte in &mut self.counters {
                *byte = (*byte >> 1) & 0x77;
            }
            self.doorkeeper.fill(0);
            self.samples = 0;
        }
        self.samples += 1;

        let hash = self.hasher.hash_one(key);
        let (word, bit) = self.door_bit(hash);
        if self.doorkeeper[word] & bit == 0 {
            self.doorkeeper[word] |= bit;
            return;
        }
        for (index, shift) in self.cells(hash) {
            let byte = &mut self.counters[index];
            if (*byte >> shift) & 15 < 15 {
                *byte += 1 << shift;
            }
        }
    }

    /// Estimates recent accesses, between 0 and 16 inclusive.
    #[must_use]
    pub fn estimate<Q: Hash + ?Sized>(&self, key: &Q) -> u8 {
        let hash = self.hasher.hash_one(key);
        let (word, bit) = self.door_bit(hash);
        let door = u8::from(self.doorkeeper[word] & bit != 0);
        let count = self
            .cells(hash)
            .into_iter()
            .fold(15, |min, (index, shift)| {
                min.min((self.counters[index] >> shift) & 15)
            });
        count + door
    }

    fn door_bit(&self, hash: u64) -> (usize, u64) {
        let address = usize::try_from((hash ^ (hash >> 32)) & (4 * self.width as u64 - 1))
            .expect("frequency sketch address fits usize");
        (address / 64, 1 << (address % 64))
    }

    fn cells(&self, hash: u64) -> [(usize, u32); 4] {
        std::array::from_fn(|row| {
            let column = usize::try_from((hash >> (16 * row)) & (self.width as u64 - 1))
                .expect("frequency sketch column fits usize");
            let cell = row * self.width + column;
            (cell / 2, if cell.is_multiple_of(2) { 0 } else { 4 })
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Segment {
    Window,
    Probation,
    Protected,
}

#[derive(Debug, Default, Clone, Copy)]
struct Queue {
    oldest: Option<usize>,
    newest: Option<usize>,
    len: usize,
}

#[derive(Debug)]
struct Entry<K, V> {
    key: K,
    value: V,
    segment: Segment,
    older: Option<usize>,
    newer: Option<usize>,
}

/// A bounded Window `TinyLFU` cache. New arrivals enter an LRU window. When
/// the window fills, its oldest entry competes on frequency with the oldest
/// probationary entry. Reused probationary entries move to a protected LRU.
///
/// Recency queues link reusable slots by index. Cache operations take
/// expected amortized constant time, including frequency-sketch aging.
#[derive(Debug)]
pub struct AdmissionCache<K, V> {
    index: HashMap<K, usize>,
    entries: Vec<Option<Entry<K, V>>>,
    free_slots: Vec<usize>,
    queues: [Queue; 3],
    sketch: FrequencySketch,
    capacity: usize,
    window_limit: usize,
    protected_limit: usize,
}

impl<K: Eq + Hash + Clone, V> AdmissionCache<K, V> {
    /// Sets a hard entry limit. A zero-capacity cache rejects every insertion.
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        // Keep a one-entry admission window even for tiny caches. The
        // zero-sized main segment is handled as a direct LRU eviction below.
        let window_limit = capacity
            .div_ceil(100)
            .min(capacity)
            .max(usize::from(capacity > 0));
        let main_limit = capacity - window_limit;
        Self {
            capacity,
            window_limit,
            // Reserve at least one probationary slot in any nonempty main cache.
            protected_limit: main_limit - main_limit.div_ceil(5),
            index: HashMap::new(),
            entries: Vec::new(),
            free_slots: Vec::new(),
            queues: [Queue::default(); 3],
            sketch: FrequencySketch::new(capacity),
        }
    }

    /// Returns the current resident entry count.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns whether there are any resident entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Returns the configured maximum resident entry count.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns whether `key` is currently resident without mutating recency or
    /// frequency statistics.
    #[must_use]
    pub fn contains_key<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> bool
    where
        K: Borrow<Q>,
    {
        self.index.contains_key(key)
    }

    /// Reads a resident value without mutating recency or frequency statistics.
    #[must_use]
    pub fn peek<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        let slot = *self.index.get(key)?;
        Some(&self.entry(slot).value)
    }

    /// Records an access (including a miss) and refreshes recency on a hit.
    pub fn get<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<&V>
    where
        K: Borrow<Q>,
    {
        self.sketch.record(key);
        let slot = *self.index.get(key)?;
        self.touch(slot);
        Some(&self.entry(slot).value)
    }

    /// Populates a key after a lookup. Returns the displaced key and value
    /// on replacement or eviction, or the input when capacity is zero.
    /// Request frequency is recorded by `get`, once per lookup.
    pub fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if self.capacity == 0 {
            return Some((key, value));
        }
        if let Some(&slot) = self.index.get(&key) {
            self.touch(slot);
            let entry = self.entry_mut(slot);
            return Some((
                entry.key.clone(),
                std::mem::replace(&mut entry.value, value),
            ));
        }

        let evicted = if self.queues[Segment::Window as usize].len == self.window_limit {
            self.advance_window()
        } else {
            None
        };

        let slot = self.free_slots.pop().unwrap_or_else(|| {
            self.entries.push(None);
            self.entries.len() - 1
        });
        self.index.insert(key.clone(), slot);
        self.entries[slot] = Some(Entry {
            key,
            value,
            segment: Segment::Window,
            older: None,
            newer: None,
        });
        self.append(slot, Segment::Window);
        evicted
    }

    /// Invalidates one resident entry. Its recent frequency history is retained.
    pub fn remove<Q: Hash + Eq + ?Sized>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let slot = *self.index.get(key)?;
        Some(self.evict(slot).1)
    }

    fn entry(&self, slot: usize) -> &Entry<K, V> {
        self.entries[slot].as_ref().expect("occupied cache slot")
    }

    fn entry_mut(&mut self, slot: usize) -> &mut Entry<K, V> {
        self.entries[slot].as_mut().expect("occupied cache slot")
    }

    fn advance_window(&mut self) -> Option<(K, V)> {
        let candidate = self.queues[Segment::Window as usize]
            .oldest
            .expect("full window");
        if self.len() < self.capacity {
            self.requeue(candidate, Segment::Probation);
            return None;
        }
        if let Some(victim) = self.queues[Segment::Probation as usize].oldest
            && self.sketch.estimate(&self.entry(candidate).key)
                > self.sketch.estimate(&self.entry(victim).key)
        {
            let evicted = self.evict(victim);
            self.requeue(candidate, Segment::Probation);
            Some(evicted)
        } else {
            // Either the probationary victim had higher or equal frequency, or
            // a capacity-one cache has no main segment; evict the window tail.
            Some(self.evict(candidate))
        }
    }

    fn touch(&mut self, slot: usize) {
        let segment = self.entry(slot).segment;
        if segment == Segment::Probation && self.protected_limit > 0 {
            if self.queues[Segment::Protected as usize].len == self.protected_limit {
                let demoted = self.queues[Segment::Protected as usize]
                    .oldest
                    .expect("full protected queue");
                self.requeue(demoted, Segment::Probation);
            }
            self.requeue(slot, Segment::Protected);
        } else if self.queues[segment as usize].newest != Some(slot) {
            self.requeue(slot, segment);
        }
    }

    fn evict(&mut self, slot: usize) -> (K, V) {
        self.detach(slot);
        let entry = self.entries[slot].take().expect("occupied cache slot");
        self.index.remove(&entry.key);
        self.free_slots.push(slot);
        (entry.key, entry.value)
    }

    fn requeue(&mut self, slot: usize, segment: Segment) {
        self.detach(slot);
        self.append(slot, segment);
    }

    fn detach(&mut self, slot: usize) {
        let entry = self.entry(slot);
        let (older, newer, segment) = (entry.older, entry.newer, entry.segment);
        if let Some(prev) = older {
            self.entry_mut(prev).newer = newer;
        } else {
            self.queues[segment as usize].oldest = newer;
        }
        if let Some(next) = newer {
            self.entry_mut(next).older = older;
        } else {
            self.queues[segment as usize].newest = older;
        }
        self.queues[segment as usize].len -= 1;
    }

    fn append(&mut self, slot: usize, segment: Segment) {
        let older = self.queues[segment as usize].newest;
        if let Some(prev) = older {
            self.entry_mut(prev).newer = Some(slot);
        } else {
            self.queues[segment as usize].oldest = Some(slot);
        }
        self.queues[segment as usize].newest = Some(slot);
        self.queues[segment as usize].len += 1;
        let entry = self.entry_mut(slot);
        entry.segment = segment;
        entry.older = older;
        entry.newer = None;
    }
}

/// Concurrent sharded wrapper around [`AdmissionCache`] for high-concurrency
/// lookups without a single global lock.
#[derive(Debug)]
pub struct ShardedAdmissionCache<K, V> {
    hasher: RandomState,
    shards: Vec<Mutex<AdmissionCache<K, V>>>,
    capacity: usize,
}

impl<K: Eq + Hash + Clone, V> ShardedAdmissionCache<K, V> {
    /// Creates a bounded sharded `W-TinyLFU` cache distributing `capacity`
    /// across `shard_count` (clamped to `1..=64` and capped by `capacity.max(1)`).
    #[must_use]
    pub fn new(capacity: usize, shard_count: usize) -> Self {
        let count = shard_count.clamp(1, 64).min(capacity.max(1));
        let base = capacity / count;
        let remainder = capacity % count;
        let shards = (0..count)
            .map(|idx| {
                let shard_cap = base + usize::from(idx < remainder);
                Mutex::new(AdmissionCache::new(shard_cap))
            })
            .collect();
        Self {
            hasher: RandomState::new(),
            shards,
            capacity,
        }
    }

    /// Returns the configured aggregate entry capacity across all shards.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns the current resident entry count across all shards.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|shard| {
                shard
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len()
            })
            .sum()
    }

    /// Returns `true` when all shards are empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Records an access (including misses) and returns a cloned resident value
    /// on hit.
    #[must_use]
    pub fn get_cloned<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        V: Clone,
    {
        let mut shard = self
            .shard_for(key)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shard.get(key).cloned()
    }

    /// Inserts or replaces an entry in its owning shard, returning any
    /// displaced `(K, V)`.
    pub fn insert(&self, key: K, value: V) -> Option<(K, V)> {
        let mut shard = self
            .shard_for(&key)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shard.insert(key, value)
    }

    /// Removes a resident entry if present.
    pub fn remove<Q: Hash + Eq + ?Sized>(&self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
    {
        let mut shard = self
            .shard_for(key)
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        shard.remove(key)
    }

    fn shard_for<Q: Hash + ?Sized>(&self, key: &Q) -> &Mutex<AdmissionCache<K, V>> {
        let hash = self.hasher.hash_one(key);
        let idx = usize::try_from(hash % (self.shards.len() as u64)).unwrap_or(0);
        &self.shards[idx]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frequency_saturates_and_decays() {
        let mut sketch = FrequencySketch::new(8);
        assert_eq!(sketch.estimate("old"), 0);
        for expected in 1..=16 {
            sketch.record("old");
            assert_eq!(sketch.estimate("old"), expected);
        }
        for _ in 16..sketch.sample_limit {
            sketch.record("old");
        }
        assert_eq!(sketch.estimate("old"), 16);
        sketch.record("old");
        assert_eq!(sketch.estimate("old"), 8);
    }

    #[test]
    fn lookup_refreshes_probation_and_hot_pages_survive_scans() {
        let mut cache = AdmissionCache::new(8);
        for key in 0..8 {
            assert_eq!(cache.get(&key), None);
            assert_eq!(cache.insert(key, key * 2), None);
        }
        for key in 0..5 {
            assert_eq!(cache.get(&key), Some(&(2 * key)));
        }
        for key in 8..1000 {
            assert_eq!(cache.get(&key), None);
            assert!(cache.insert(key, key * 2).is_some());
            assert_eq!(cache.len(), 8);
        }
        for key in 0..5 {
            assert_eq!(cache.get(&key), Some(&(2 * key)));
        }
    }

    #[test]
    fn repeated_misses_admit_a_new_working_set() {
        // All incumbents have zero frequency, even after populating the cache.
        let mut cache = AdmissionCache::new(3);
        for key in 0..3 {
            cache.insert(key, key);
        }
        // Observe requests for key 3 before its fill completes.
        for _ in 0..8 {
            assert!(cache.get(&3).is_none());
        }
        cache.insert(3, 3);
        let evicted = cache.insert(4, 4).unwrap();
        assert_ne!(evicted.0, 3);
        assert_eq!(cache.get(&3), Some(&3));
    }

    #[test]
    fn capacity_replacement_and_borrowed_invalidation() {
        let mut disabled = AdmissionCache::new(0);
        assert_eq!(disabled.insert("a", 1), Some(("a", 1)));
        assert_eq!(disabled.get(&"a"), None);

        let mut one = AdmissionCache::new(1);
        assert_eq!(one.insert("a".to_owned(), 1), None);
        assert_eq!(one.insert("a".to_owned(), 2), Some(("a".to_owned(), 1)));
        assert_eq!(one.get("a"), Some(&2));
        assert_eq!(one.insert("b".to_owned(), 3), Some(("a".to_owned(), 2)));
        assert_eq!(one.remove("a"), None);
        assert_eq!(one.remove("b"), Some(3));
        assert!(one.is_empty());
    }

    #[test]
    fn queue_membership_and_evictions_match_the_resident_set() {
        let mut cache = AdmissionCache::new(130); // two-slot window
        let mut resident = HashMap::new();
        let mut seed = 1_u32;
        for tick in 0..10_000 {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let key = (seed >> 16) % 190;
            match seed % 8 {
                0 => assert_eq!(cache.remove(&key), resident.remove(&key)),
                1..=4 => assert_eq!(cache.get(&key), resident.get(&key)),
                _ => {
                    if let Some((evicted, value)) = cache.insert(key, tick) {
                        assert_eq!(resident.remove(&evicted), Some(value));
                    }
                    resident.insert(key, tick);
                }
            }
            assert_eq!(cache.len(), resident.len());
            assert!(cache.entries.len() <= cache.capacity);
            assert_eq!(cache.free_slots.len() + cache.len(), cache.entries.len());
            for (segment, queue) in cache.queues.iter().enumerate() {
                let mut cur = queue.oldest;
                let mut prev = None;
                let mut count = 0;
                while let Some(slot) = cur {
                    let entry = cache.entry(slot);
                    assert_eq!(entry.segment as usize, segment);
                    assert_eq!(entry.older, prev);
                    assert_eq!(resident.get(&entry.key), Some(&entry.value));
                    prev = cur;
                    cur = entry.newer;
                    count += 1;
                    assert!(count <= queue.len);
                }
                assert_eq!(prev, queue.newest);
                assert_eq!(count, queue.len);
            }
        }
    }

    #[test]
    fn sharded_admission_cache_bounds_capacity_and_retains_hot_keys() {
        let cache = ShardedAdmissionCache::new(64, 4);
        assert_eq!(cache.capacity(), 64);
        assert!(cache.is_empty());

        for idx in 0..8 {
            let key = format!("hot-{idx}");
            assert_eq!(cache.get_cloned(key.as_str()), None);
            assert_eq!(cache.insert(key, idx), None);
        }
        // Push hot keys out of per-shard admission windows, then promote them via hits.
        for idx in 0..16 {
            let key = format!("pad-{idx}");
            let _ = cache.get_cloned(key.as_str());
            let _ = cache.insert(key, idx);
        }
        for _ in 0..6 {
            for idx in 0..8 {
                let key = format!("hot-{idx}");
                assert_eq!(cache.get_cloned(key.as_str()), Some(idx));
            }
        }
        for idx in 0..300 {
            let key = format!("scan-{idx}");
            let _ = cache.get_cloned(key.as_str());
            let _ = cache.insert(key, idx);
        }
        assert!(cache.len() <= 64);
        for idx in 0..8 {
            let key = format!("hot-{idx}");
            assert_eq!(cache.get_cloned(key.as_str()), Some(idx));
        }
        assert_eq!(cache.remove("hot-0"), Some(0));
        assert_eq!(cache.get_cloned("hot-0"), None);
    }
}
