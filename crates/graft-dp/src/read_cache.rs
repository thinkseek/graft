//! Bounded zero-staleness ref-resolution and content-addressed ODB read caches.
//!
//! 1. **Reftable stamp**: reads `(dev, ino, len, mtime, bytes)` of
//!    `reftable/tables.list` (~50 B, ~3 us). Git commits every reftable ref
//!    update by atomically renaming `tables.list`, guaranteeing zero staleness.
//! 2. **Content-addressed ODB cache**: keyed strictly by canonical resolved Git
//!    OIDs plus `RepoIdentity` `(dev, ino)` and `shallow_stamp`. Only positive
//!    results with empty `extra_env` are cached, bounded by entry/byte caps,
//!    and invalidated per-repo on ODB maintenance.

use std::any::Any;
use std::collections::HashMap;
use std::fs;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

pub(crate) type FileStamp = (u64, u64, u64, i64, i64);
pub(crate) type RefTableStamp = (FileStamp, Vec<u8>);

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RepoIdentity(pub(crate) PathBuf, u64, u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum RefKind {
    Ref {},
    Commit {},
    Tree {},
}

#[cfg(unix)]
pub(crate) fn file_stamp(path: &Path) -> Option<FileStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path).ok()?;
    Some((m.dev(), m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}

#[cfg(not(unix))]
pub(crate) fn file_stamp(_path: &Path) -> Option<FileStamp> {
    None
}

#[cfg(unix)]
pub(crate) fn repo_identity(git_dir: &Path) -> Option<RepoIdentity> {
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(git_dir).ok()?;
    Some(RepoIdentity(git_dir.to_path_buf(), m.dev(), m.ino()))
}

#[cfg(not(unix))]
pub(crate) fn repo_identity(_git_dir: &Path) -> Option<RepoIdentity> {
    None
}

pub(crate) fn reftable_stamp(git_dir: &Path) -> Option<RefTableStamp> {
    let path = git_dir.join("reftable").join("tables.list");
    let meta = file_stamp(&path)?;
    if meta.2 > 64 * 1024 {
        return None;
    }
    Some((meta, fs::read(&path).ok()?))
}

pub(crate) fn shallow_stamp(git_dir: &Path) -> Option<FileStamp> {
    file_stamp(&git_dir.join("shallow"))
}

struct CacheSlot<V> {
    val: V,
    bytes: usize,
    last_used: AtomicU64,
}

struct CacheMap<K, V> {
    entries: HashMap<K, CacheSlot<V>>,
    total_bytes: usize,
}

/// Thread-safe, read-lock-on-hit LRU cache bounded by entry count and total bytes.
pub(crate) struct BoundedCache<K, V> {
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    clock: AtomicU64,
    state: RwLock<CacheMap<K, V>>,
}

impl<K: Eq + Hash + Clone, V: Clone> BoundedCache<K, V> {
    pub(crate) fn new(max_entries: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            max_entry_bytes,
            clock: AtomicU64::new(1),
            state: RwLock::new(CacheMap {
                entries: HashMap::new(),
                total_bytes: 0,
            }),
        }
    }

    pub(crate) fn get(&self, key: &K) -> Option<V> {
        let guard = self.state.read().unwrap_or_else(|e| e.into_inner());
        let slot = guard.entries.get(key)?;
        slot.last_used.store(
            self.clock.fetch_add(1, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        Some(slot.val.clone())
    }

    pub(crate) fn put(&self, key: K, val: V, bytes: usize) {
        if bytes > self.max_entry_bytes {
            return;
        }
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.entries.remove(&key) {
            guard.total_bytes = guard.total_bytes.saturating_sub(prev.bytes);
        }
        if guard.entries.len() >= self.max_entries
            || guard.total_bytes.saturating_add(bytes) > self.max_bytes
        {
            let mut order: Vec<(u64, K)> = guard
                .entries
                .iter()
                .map(|(k, v)| (v.last_used.load(Ordering::Relaxed), k.clone()))
                .collect();
            order.sort_unstable_by_key(|(t, _)| *t);
            for (_, old_k) in order {
                if guard.entries.len() < self.max_entries
                    && guard.total_bytes.saturating_add(bytes) <= self.max_bytes
                {
                    break;
                }
                if let Some(removed) = guard.entries.remove(&old_k) {
                    guard.total_bytes = guard.total_bytes.saturating_sub(removed.bytes);
                }
            }
        }
        guard.total_bytes = guard.total_bytes.saturating_add(bytes);
        guard.entries.insert(
            key,
            CacheSlot {
                val,
                bytes,
                last_used: AtomicU64::new(tick),
            },
        );
    }

    pub(crate) fn retain(&self, mut keep: impl FnMut(&K) -> bool) {
        let mut guard = self.state.write().unwrap_or_else(|e| e.into_inner());
        let mut removed = 0usize;
        guard.entries.retain(|k, v| {
            if keep(k) {
                true
            } else {
                removed = removed.saturating_add(v.bytes);
                false
            }
        });
        guard.total_bytes = guard.total_bytes.saturating_sub(removed);
    }
}

type RefCacheKey = (PathBuf, String, RefKind);

fn global_ref_cache() -> &'static BoundedCache<RefCacheKey, (RefTableStamp, String)> {
    static CACHE: OnceLock<BoundedCache<RefCacheKey, (RefTableStamp, String)>> = OnceLock::new();
    CACHE.get_or_init(|| BoundedCache::new(4_096, 2 * 1024 * 1024, 16 * 1024))
}

pub(crate) fn get_cached_ref(
    git_dir: &Path,
    rev: &str,
    kind: RefKind,
    stamp: &RefTableStamp,
) -> Option<String> {
    let key = (git_dir.to_path_buf(), rev.to_string(), kind);
    let (cached_stamp, oid) = global_ref_cache().get(&key)?;
    (cached_stamp == *stamp).then_some(oid)
}

pub(crate) fn put_cached_ref(
    git_dir: &Path,
    rev: &str,
    kind: RefKind,
    stamp: RefTableStamp,
    oid: String,
) {
    let cost = stamp.1.len() + oid.len() + rev.len() + 128;
    let key = (git_dir.to_path_buf(), rev.to_string(), kind);
    global_ref_cache().put(key, (stamp, oid), cost);
}

pub(crate) fn invalidate_repo_refs(git_dir: &Path) {
    global_ref_cache().retain(|(dir, _, _)| dir != git_dir);
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum OdbKey {
    PatchDiff(RepoIdentity, String, String, usize, Option<FileStamp>),
    ListTree(RepoIdentity, String, String, u8),
    BlobPreview(RepoIdentity, String, String, usize),
    ListCommits(
        RepoIdentity,
        String,
        String,
        String,
        usize,
        usize,
        Option<FileStamp>,
    ),
    CommitInfo(RepoIdentity, String),
    ReadBlob(RepoIdentity, String, String),
    ReadGitBlob(RepoIdentity, String, String, usize),
    DiffStat(RepoIdentity, String, String, u8, Option<FileStamp>),
}

impl OdbKey {
    pub(crate) fn git_dir(&self) -> &Path {
        match self {
            Self::PatchDiff(r, ..)
            | Self::ListTree(r, ..)
            | Self::BlobPreview(r, ..)
            | Self::ListCommits(r, ..)
            | Self::CommitInfo(r, ..)
            | Self::ReadBlob(r, ..)
            | Self::ReadGitBlob(r, ..)
            | Self::DiffStat(r, ..) => &r.0,
        }
    }
}

pub(crate) type OdbReadCache = BoundedCache<OdbKey, Arc<dyn Any + Send + Sync>>;

pub(crate) fn new_odb_cache() -> OdbReadCache {
    BoundedCache::new(1_024, 24 * 1024 * 1024, 2 * 1024 * 1024)
}
