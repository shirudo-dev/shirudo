// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! A bounded cache with an optional lifetime. Anyone who reaches a
//! service can name an instance or a key, so the number of entries is
//! capped: a flood of claims costs lookups, never memory.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct Cache<V> {
    ttl: Option<Duration>,
    cap: usize,
    entries: Mutex<HashMap<String, (V, Instant)>>,
}

impl<V: Clone> Cache<V> {
    /// A cache of at most `cap` entries, each kept for `ttl`, or for as
    /// long as there is room when `ttl` is None.
    pub fn new(ttl: Option<Duration>, cap: usize) -> Cache<V> {
        Cache {
            ttl,
            cap,
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn fresh(&self, stored: Instant, now: Instant) -> bool {
        self.ttl
            .is_none_or(|ttl| now.saturating_duration_since(stored) < ttl)
    }

    /// The entry, unless it has outlived the lifetime.
    pub fn get(&self, key: &str, now: Instant) -> Option<V> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let (value, stored) = entries.get(key)?;
        self.fresh(*stored, now).then(|| value.clone())
    }

    /// The entry whatever its age. For a record, which says what was
    /// decided, where a stale answer is still the answer that was given.
    pub fn peek(&self, key: &str) -> Option<V> {
        let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        entries.get(key).map(|(value, _)| value.clone())
    }

    pub fn insert(&self, key: &str, value: V, now: Instant) {
        let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if entries.len() >= self.cap && !entries.contains_key(key) {
            entries.retain(|_, (_, stored)| self.fresh(*stored, now));
            // Still full of live entries: start over. Every entry can
            // be fetched again.
            if entries.len() >= self.cap {
                entries.clear();
            }
        }
        entries.insert(key.to_string(), (value, now));
    }

    /// Forgets every entry.
    pub fn clear(&self) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);

    #[test]
    fn an_entry_lives_for_its_ttl() {
        let cache = Cache::new(Some(5 * MINUTE), 8);
        let start = Instant::now();
        cache.insert("i-1", "refused", start);
        assert_eq!(cache.get("i-1", start), Some("refused"));
        assert_eq!(cache.get("i-1", start + 4 * MINUTE), Some("refused"));
        assert_eq!(cache.get("i-1", start + 5 * MINUTE), None);
        assert_eq!(cache.get("i-2", start), None);
        // A record still reads what was decided.
        assert_eq!(cache.peek("i-1"), Some("refused"));
    }

    #[test]
    fn an_entry_is_replaced() {
        let cache = Cache::new(Some(5 * MINUTE), 8);
        let start = Instant::now();
        cache.insert("i-1", 1, start);
        cache.insert("i-1", 2, start + 6 * MINUTE);
        assert_eq!(cache.get("i-1", start + 10 * MINUTE), Some(2));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn without_a_ttl_an_entry_stays() {
        let cache = Cache::new(None, 8);
        let start = Instant::now();
        cache.insert("i-1", 1, start);
        assert_eq!(cache.get("i-1", start + 10_000 * MINUTE), Some(1));
    }

    #[test]
    fn a_cleared_cache_holds_nothing() {
        let cache = Cache::new(Some(5 * MINUTE), 8);
        let start = Instant::now();
        cache.insert("a", 1, start);
        cache.insert("b", 2, start);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.get("a", start), None);
        // Not what was decided before, either.
        assert_eq!(cache.peek("b"), None);
        cache.insert("a", 3, start);
        assert_eq!(cache.get("a", start), Some(3));
    }

    #[test]
    fn the_cap_holds() {
        let cache = Cache::new(Some(5 * MINUTE), 4);
        let start = Instant::now();
        for n in 0..4 {
            cache.insert(&format!("old-{n}"), n, start);
        }
        // The stale entries make room.
        cache.insert("new-0", 0, start + 6 * MINUTE);
        assert_eq!(cache.len(), 1);
        // Live entries do too, all at once.
        for n in 1..=4 {
            cache.insert(&format!("new-{n}"), n, start + 6 * MINUTE);
        }
        assert!(cache.len() <= 4);
        assert_eq!(cache.get("new-4", start + 6 * MINUTE), Some(4));
        assert!(!cache.is_empty());
    }
}
