//! Zero-dependency, amortized O(1) bounded LRU map (`RC-4`).
//!
//! Uses a generation-stamped `HashMap<K, (V, u64)>` paired with a `VecDeque<(K, u64)>`
//! access queue. Updating or reading a key stamps a fresh monotonic generation and
//! pushes to the back; eviction pops stale entries from the front until an active
//! least-recently-used key is removed. Never calls `.clear()` on live security state.

use std::collections::{HashMap, VecDeque};
use std::hash::Hash;

#[derive(Debug, Clone)]
pub(crate) struct BoundedLruMap<K, V> {
    map: HashMap<K, (V, u64)>,
    order: VecDeque<(K, u64)>,
    cap: usize,
    gen: u64,
}

impl<K, V> BoundedLruMap<K, V>
where
    K: Eq + Hash + Clone,
{
    pub(crate) fn new(cap: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
            gen: 0,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    #[allow(dead_code)]
    pub(crate) fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    #[allow(dead_code)]
    pub(crate) fn contains_key(&self, key: &K) -> bool {
        self.map.contains_key(key)
    }

    /// Look up `key` without modifying recency ordering (for `&self` callers).
    pub(crate) fn peek(&self, key: &K) -> Option<&V> {
        self.map.get(key).map(|(v, _)| v)
    }

    /// Look up `key` and promote it to most-recently-used.
    #[allow(dead_code)]
    pub(crate) fn get(&mut self, key: &K) -> Option<&V> {
        let g = self.next_gen();
        let entry = self.map.get_mut(key)?;
        entry.1 = g;
        self.order.push_back((key.clone(), g));
        self.maybe_compact();
        self.map.get(key).map(|(v, _)| v)
    }

    /// Insert or update `key`, promoting it to most-recently-used and evicting
    /// the least-recently-used entry if capacity would be exceeded.
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        let g = self.next_gen();
        let is_new = !self.map.contains_key(&key);
        if is_new {
            self.evict_while_full();
        }
        let prev = self.map.insert(key.clone(), (value, g)).map(|(v, _)| v);
        self.order.push_back((key, g));
        self.maybe_compact();
        prev
    }

    pub(crate) fn remove(&mut self, key: &K) -> Option<V> {
        self.map.remove(key).map(|(v, _)| v)
    }

    pub(crate) fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) {
        self.map.retain(|k, (v, _)| f(k, v));
        if self.map.is_empty() {
            self.order.clear();
        } else {
            self.maybe_compact();
        }
    }

    #[inline]
    fn next_gen(&mut self) -> u64 {
        self.gen = self.gen.wrapping_add(1);
        self.gen
    }

    fn evict_while_full(&mut self) {
        while self.map.len() >= self.cap {
            let Some((old_k, old_g)) = self.order.pop_front() else {
                break;
            };
            let matches_live = self
                .map
                .get(&old_k)
                .is_some_and(|(_, live_g)| *live_g == old_g);
            if matches_live {
                self.map.remove(&old_k);
            }
        }
    }

    fn maybe_compact(&mut self) {
        let limit = self.cap.saturating_mul(4).max(64);
        if self.order.len() <= limit {
            return;
        }
        let map = &self.map;
        self.order.retain(|(k, g)| {
            map.get(k).is_some_and(|(_, live_g)| *live_g == *g)
        });
    }
}
