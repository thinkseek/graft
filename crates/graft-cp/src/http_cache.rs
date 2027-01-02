//! Bounded, read-lock-on-hit pre-encoded HTTP JSON response cache.
//!
//! Stores wire-ready `(Arc<Vec<u8>>, WireEncoding)` payloads keyed by explicit
//! state stamps (`repo_rev` from [`crate::store::Store`] and/or resolved Git
//! OIDs) so warm Control Plane reads avoid struct cloning, `serde_json`
//! serialization, and `flate2` gzip compression on every request.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use crate::store::ChangeDetailLevel;

const MAX_ENTRIES: usize = 256;
const MAX_TOTAL_BYTES: usize = 24 * 1024 * 1024;
const MAX_ENTRY_BYTES: usize = 10 * 1024 * 1024;

/// Wire encoding of an HTTP response body (closed sum type; zero booleans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum WireEncoding {
    Identity {},
    Gzip {},
}

/// Exact invalidation key for a cacheable 200 OK Control Plane JSON response.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum HttpCacheKey {
    ListChanges {
        repo: String,
        rev: u64,
        state: Option<&'static str>,
        offset: usize,
        limit: Option<usize>,
        detail: ChangeDetailLevel,
    },
    ShadowStatus {
        repo: String,
        rev: u64,
    },
    ShadowReport {
        repo: String,
        rev: u64,
    },
    Radar {
        repo: String,
        rev: u64,
        base_oid: String,
    },
    Train {
        repo: String,
        rev: u64,
        base_oid: String,
    },
    ChangeDiff {
        repo: String,
        rev: u64,
        base_oid: String,
        head_oid: String,
        max_bytes: usize,
    },
    BrowseTree {
        repo: String,
        rev: u64,
        req_rev: String,
        resolved_oid: String,
        path: String,
    },
    BrowseBlob {
        repo: String,
        rev: u64,
        req_rev: String,
        resolved_oid: String,
        path: String,
        max_bytes: usize,
    },
    BrowseCommits {
        repo: String,
        rev: u64,
        req_rev: String,
        resolved_oid: String,
        path: String,
        skip: usize,
        limit: usize,
    },
    CommitDiff {
        repo: String,
        rev: u64,
        resolved_oid: String,
    },
    ChangeFiles {
        repo: String,
        rev: u64,
        num: i64,
        base_oid: String,
        head_oid: String,
    },
    ChangeCommits {
        repo: String,
        rev: u64,
        num: i64,
        base_oid: String,
        head_oid: String,
        skip: usize,
        limit: usize,
    },
}

type FullKey = (HttpCacheKey, WireEncoding);

struct CacheEntry {
    body: Arc<Vec<u8>>,
    wire: WireEncoding,
    last_used: AtomicU64,
}

#[derive(Default)]
struct CacheInner {
    map: HashMap<FullKey, CacheEntry>,
    total_bytes: usize,
}

/// Thread-safe, strictly byte- and entry-bounded LRU response cache.
///
/// Cache hits take only a shared `RwLock::read` and bump an `AtomicU64` LRU
/// timestamp so concurrent readers never serialize on a write lock.
pub(crate) struct HttpReadCache {
    inner: RwLock<CacheInner>,
    clock: AtomicU64,
}

impl HttpReadCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(CacheInner::default()),
            clock: AtomicU64::new(1),
        }
    }

    pub(crate) fn get(
        &self,
        key: &HttpCacheKey,
        accept: WireEncoding,
    ) -> Option<(Arc<Vec<u8>>, WireEncoding)> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let full = (key.clone(), accept);
        let entry = guard.map.get(&full)?;
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        entry.last_used.store(tick, Ordering::Relaxed);
        Some((Arc::clone(&entry.body), entry.wire))
    }

    pub(crate) fn insert(
        &self,
        key: HttpCacheKey,
        accept: WireEncoding,
        body: Arc<Vec<u8>>,
        wire: WireEncoding,
    ) {
        let size = body.len();
        if size > MAX_ENTRY_BYTES {
            return;
        }
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        let full = (key, accept);
        let mut guard = self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(prev) = guard.map.remove(&full) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.body.len());
        }
        while !guard.map.is_empty()
            && (guard.map.len() >= MAX_ENTRIES
                || guard.total_bytes.saturating_add(size) > MAX_TOTAL_BYTES)
        {
            let Some(victim) = guard
                .map
                .iter()
                .min_by_key(|(_, e)| e.last_used.load(Ordering::Relaxed))
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some(removed) = guard.map.remove(&victim) {
                guard.total_bytes = guard.total_bytes.saturating_sub(removed.body.len());
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(size);
        guard.map.insert(
            full,
            CacheEntry {
                body,
                wire,
                last_used: AtomicU64::new(tick),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status_key(rev: u64) -> HttpCacheKey {
        HttpCacheKey::ShadowStatus {
            repo: "org/demo".to_string(),
            rev,
        }
    }

    fn total_bytes(cache: &HttpReadCache) -> usize {
        cache
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .total_bytes
    }

    fn entry_count(cache: &HttpReadCache) -> usize {
        cache
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .map
            .len()
    }

    #[test]
    fn isolates_wire_encoding_for_same_key() {
        let cache = HttpReadCache::new();
        let key = status_key(1);
        let raw = Arc::new(b"identity-payload".to_vec());
        let gz = Arc::new(b"gzip-payload".to_vec());

        cache.insert(
            key.clone(),
            WireEncoding::Identity {},
            Arc::clone(&raw),
            WireEncoding::Identity {},
        );
        cache.insert(
            key.clone(),
            WireEncoding::Gzip {},
            Arc::clone(&gz),
            WireEncoding::Gzip {},
        );

        assert_eq!(entry_count(&cache), 2);
        assert_eq!(total_bytes(&cache), raw.len() + gz.len());
        assert_eq!(
            cache.get(&key, WireEncoding::Identity {}),
            Some((raw, WireEncoding::Identity {}))
        );
        assert_eq!(
            cache.get(&key, WireEncoding::Gzip {}),
            Some((gz, WireEncoding::Gzip {}))
        );
        assert_eq!(cache.get(&status_key(2), WireEncoding::Identity {}), None);
    }

    #[test]
    fn overwrite_updates_total_bytes_without_double_counting() {
        let cache = HttpReadCache::new();
        let key = status_key(1);
        let gz = Arc::new(vec![b'g'; 30]);

        cache.insert(
            key.clone(),
            WireEncoding::Gzip {},
            Arc::clone(&gz),
            WireEncoding::Gzip {},
        );
        cache.insert(
            key.clone(),
            WireEncoding::Identity {},
            Arc::new(vec![b'a'; 100]),
            WireEncoding::Identity {},
        );
        assert_eq!(entry_count(&cache), 2);
        assert_eq!(total_bytes(&cache), 130);

        let bigger = Arc::new(vec![b'b'; 250]);
        cache.insert(
            key.clone(),
            WireEncoding::Identity {},
            Arc::clone(&bigger),
            WireEncoding::Identity {},
        );
        assert_eq!(entry_count(&cache), 2);
        assert_eq!(total_bytes(&cache), 280);
        assert_eq!(
            cache.get(&key, WireEncoding::Identity {}),
            Some((bigger, WireEncoding::Identity {}))
        );

        let smaller = Arc::new(vec![b'c'; 40]);
        cache.insert(
            key.clone(),
            WireEncoding::Identity {},
            Arc::clone(&smaller),
            WireEncoding::Identity {},
        );
        assert_eq!(entry_count(&cache), 2);
        assert_eq!(total_bytes(&cache), 70);
        assert_eq!(
            cache.get(&key, WireEncoding::Identity {}),
            Some((smaller, WireEncoding::Identity {}))
        );
        assert_eq!(
            cache.get(&key, WireEncoding::Gzip {}),
            Some((gz, WireEncoding::Gzip {}))
        );
    }

    #[test]
    fn rejects_oversize_entry_and_accepts_exact_limit() {
        let cache = HttpReadCache::new();
        let oversized = status_key(1);
        cache.insert(
            oversized.clone(),
            WireEncoding::Identity {},
            Arc::new(vec![0u8; MAX_ENTRY_BYTES + 1]),
            WireEncoding::Identity {},
        );
        assert_eq!(cache.get(&oversized, WireEncoding::Identity {}), None);
        assert_eq!(entry_count(&cache), 0);
        assert_eq!(total_bytes(&cache), 0);

        let at_limit = status_key(2);
        let body = Arc::new(vec![7u8; MAX_ENTRY_BYTES]);
        cache.insert(
            at_limit.clone(),
            WireEncoding::Identity {},
            Arc::clone(&body),
            WireEncoding::Identity {},
        );
        assert_eq!(entry_count(&cache), 1);
        assert_eq!(total_bytes(&cache), MAX_ENTRY_BYTES);
        assert_eq!(
            cache.get(&at_limit, WireEncoding::Identity {}),
            Some((body, WireEncoding::Identity {}))
        );
    }

    #[test]
    fn evicts_lru_entry_at_max_entries_honoring_get_recency() {
        let cache = HttpReadCache::new();
        for rev in 0..MAX_ENTRIES as u64 {
            cache.insert(
                status_key(rev),
                WireEncoding::Identity {},
                Arc::new(vec![rev as u8; 16]),
                WireEncoding::Identity {},
            );
        }
        assert_eq!(entry_count(&cache), MAX_ENTRIES);
        assert_eq!(total_bytes(&cache), MAX_ENTRIES * 16);

        // Touch rev=0 so rev=1 becomes the least recently used entry.
        assert!(
            cache
                .get(&status_key(0), WireEncoding::Identity {})
                .is_some()
        );

        let newest = status_key(MAX_ENTRIES as u64);
        cache.insert(
            newest.clone(),
            WireEncoding::Identity {},
            Arc::new(vec![0xff; 16]),
            WireEncoding::Identity {},
        );

        assert_eq!(entry_count(&cache), MAX_ENTRIES);
        assert_eq!(total_bytes(&cache), MAX_ENTRIES * 16);
        assert!(
            cache
                .get(&status_key(0), WireEncoding::Identity {})
                .is_some()
        );
        assert_eq!(cache.get(&status_key(1), WireEncoding::Identity {}), None);
        assert!(cache.get(&newest, WireEncoding::Identity {}).is_some());
    }

    #[test]
    fn evicts_lru_entry_at_max_total_bytes_and_saturates_overflow() {
        let cache = HttpReadCache::new();
        let chunk = 9 * 1024 * 1024;
        cache.insert(
            status_key(1),
            WireEncoding::Identity {},
            Arc::new(vec![1u8; chunk]),
            WireEncoding::Identity {},
        );
        cache.insert(
            status_key(2),
            WireEncoding::Identity {},
            Arc::new(vec![2u8; chunk]),
            WireEncoding::Identity {},
        );
        // Touch key 1 so key 2 is evicted when inserting a third 9 MiB entry.
        assert!(
            cache
                .get(&status_key(1), WireEncoding::Identity {})
                .is_some()
        );
        cache.insert(
            status_key(3),
            WireEncoding::Identity {},
            Arc::new(vec![3u8; chunk]),
            WireEncoding::Identity {},
        );
        assert_eq!(entry_count(&cache), 2);
        assert_eq!(total_bytes(&cache), chunk * 2);
        assert!(
            cache
                .get(&status_key(1), WireEncoding::Identity {})
                .is_some()
        );
        assert_eq!(cache.get(&status_key(2), WireEncoding::Identity {}), None);
        assert!(
            cache
                .get(&status_key(3), WireEncoding::Identity {})
                .is_some()
        );

        // Simulate corrupted total_bytes near usize::MAX to confirm saturating_add avoids overflow.
        {
            let mut guard = cache
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.total_bytes = usize::MAX;
        }
        cache.insert(
            status_key(4),
            WireEncoding::Identity {},
            Arc::new(vec![4u8; 8]),
            WireEncoding::Identity {},
        );
        assert_eq!(entry_count(&cache), 1);
        assert_eq!(
            total_bytes(&cache),
            usize::MAX.saturating_sub(chunk * 2).saturating_add(8)
        );
        assert!(
            cache
                .get(&status_key(4), WireEncoding::Identity {})
                .is_some()
        );

        {
            let mut guard = cache
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.map.clear();
            guard.total_bytes = usize::MAX;
        }
        cache.insert(
            status_key(5),
            WireEncoding::Identity {},
            Arc::new(vec![5u8; 8]),
            WireEncoding::Identity {},
        );
        assert_eq!(entry_count(&cache), 1);
        assert_eq!(total_bytes(&cache), usize::MAX);
        assert!(
            cache
                .get(&status_key(5), WireEncoding::Identity {})
                .is_some()
        );
    }

    #[test]
    fn recovers_from_poisoned_rwlock_on_get_and_insert() {
        let cache = HttpReadCache::new();
        let initial = Arc::new(b"before-poison".to_vec());
        cache.insert(
            status_key(1),
            WireEncoding::Identity {},
            Arc::clone(&initial),
            WireEncoding::Identity {},
        );

        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = cache
                .inner
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            panic!("intentional poison");
        }));
        assert!(cache.inner.is_poisoned());

        assert_eq!(
            cache.get(&status_key(1), WireEncoding::Identity {}),
            Some((initial, WireEncoding::Identity {}))
        );

        let after = Arc::new(b"after-poison".to_vec());
        cache.insert(
            status_key(2),
            WireEncoding::Gzip {},
            Arc::clone(&after),
            WireEncoding::Gzip {},
        );
        assert_eq!(
            cache.get(&status_key(2), WireEncoding::Gzip {}),
            Some((after, WireEncoding::Gzip {}))
        );
    }
}
