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
        let guard = self.inner.read().expect("http read cache poisoned");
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
        let mut guard = self.inner.write().expect("http read cache poisoned");
        if let Some(prev) = guard.map.remove(&full) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.body.len());
        }
        while !guard.map.is_empty()
            && (guard.map.len() >= MAX_ENTRIES || guard.total_bytes + size > MAX_TOTAL_BYTES)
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
        guard.total_bytes += size;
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
