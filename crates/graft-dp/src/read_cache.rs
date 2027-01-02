//! Bounded zero-staleness ref-resolution and content-addressed ODB read caches.

use std::any::Any;
use std::collections::HashMap;
use std::fs;
use std::hash::Hash;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use graft_core::wire::Ref;
use sha2::{Digest, Sha256};

pub(crate) type FileStamp = (u64, u64, u64, i64, i64);
pub(crate) type RefTableStamp = (FileStamp, Vec<u8>);

fn maintain_gens() -> &'static RwLock<HashMap<PathBuf, u64>> {
    static G: OnceLock<RwLock<HashMap<PathBuf, u64>>> = OnceLock::new();
    G.get_or_init(|| RwLock::new(HashMap::new()))
}

pub(crate) fn maintain_gen_for(git_dir: &Path) -> u64 {
    maintain_gens()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(git_dir)
        .copied()
        .unwrap_or(1)
}

pub(crate) fn bump_maintain_gen(git_dir: &Path) {
    let mut map = maintain_gens().write().unwrap_or_else(|e| e.into_inner());
    let entry = map.entry(git_dir.to_path_buf()).or_insert(1);
    *entry = entry.saturating_add(1);
}

/// Digest of `refs/replace/*` (closed sum type; zero booleans). Cached by
/// `reftable/tables.list` so normal pushes without replace-ref changes keep
/// content-addressed ODB entries warm across every push and shadow sync.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum ReplaceStamp {
    None {},
    Digest([u8; 32]),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct RepoEnvStamp {
    pub(crate) git_dir: PathBuf,
    dir_id: (u64, u64),
    maintain_gen: u64,
    pub(crate) replace: ReplaceStamp,
    files: [Option<FileStamp>; 5],
}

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

pub(crate) fn reftable_stamp(git_dir: &Path) -> Option<RefTableStamp> {
    let path = git_dir.join("reftable").join("tables.list");
    let meta = file_stamp(&path)?;
    (meta.2 <= 64 * 1024).then(|| fs::read(&path).ok().map(|b| (meta, b)))?
}

pub(crate) fn shallow_stamp(git_dir: &Path) -> Option<FileStamp> {
    file_stamp(&git_dir.join("shallow"))
}

pub(crate) fn pack_dir_stamp(git_dir: &Path) -> Option<FileStamp> {
    file_stamp(&git_dir.join("objects/pack"))
}

pub(crate) fn is_cacheable_reftable_ref(rev: &str) -> bool {
    if rev == "HEAD" {
        return true;
    }
    let bad =
        |b: u8| b <= 0x20 || matches!(b, b'~' | b'^' | b':' | b'@' | b'\\' | b'*' | b'?' | b'[');
    if rev.is_empty() || rev.contains("..") || rev.bytes().any(bad) {
        return false;
    }
    let pseudo = rev.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
    let hex = (4..=64).contains(&rev.len()) && rev.bytes().all(|b| b.is_ascii_hexdigit());
    rev.starts_with("refs/") || (!pseudo && !hex)
}

fn replace_cache() -> &'static BoundedCache<PathBuf, (RefTableStamp, ReplaceStamp)> {
    static C: OnceLock<BoundedCache<PathBuf, (RefTableStamp, ReplaceStamp)>> = OnceLock::new();
    C.get_or_init(|| BoundedCache::new(1_024, 1024 * 1024, 16 * 1024))
}

fn replace_refs_stamp(git_dir: &Path) -> Option<ReplaceStamp> {
    let rt = reftable_stamp(git_dir)?;
    let key = git_dir.to_path_buf();
    if let Some((cached_rt, stamp)) = replace_cache().get(&key)
        && cached_rt == rt
    {
        return Some(stamp);
    }
    let raw = crate::gitexec::list_replace_refs_raw(&git_dir.display().to_string()).ok()?;
    let stamp = if raw.is_empty() {
        ReplaceStamp::None {}
    } else {
        ReplaceStamp::Digest(Sha256::digest(&raw).into())
    };
    if reftable_stamp(git_dir).as_ref() != Some(&rt) {
        return None;
    }
    let cost = rt.1.len() + 128;
    replace_cache().put(key, (rt, stamp.clone()), cost);
    Some(stamp)
}

/// Snapshot of repo-local inputs affecting isolated `gitexec` ODB reads.
/// Returns `None` on legacy `files`-backend repos, worktree-config repos, or
/// repo configs referencing external includes/attributes/filters/merge/diff drivers.
pub(crate) fn repo_env_stamp(git_dir: &Path) -> Option<RepoEnvStamp> {
    let dm = file_stamp(git_dir)?;
    if file_stamp(&git_dir.join("config.worktree")).is_some() {
        return None;
    }
    let cfg_path = git_dir.join("config");
    let config = file_stamp(&cfg_path);
    if let Some(meta) = config {
        if meta.2 > 64 * 1024 {
            return None;
        }
        let lower = String::from_utf8_lossy(&fs::read(&cfg_path).ok()?).to_ascii_lowercase();
        let bad = [
            "include",
            "attributesfile",
            "textconv",
            "external",
            "command",
            "attr.tree",
            "[attr]",
            "[merge",
            ".driver",
        ];
        if bad.iter().any(|n| lower.contains(n))
            || lower.contains("[filter ")
            || lower.contains("filter.")
        {
            return None;
        }
    }
    let maintain_gen = maintain_gen_for(git_dir);
    let replace = replace_refs_stamp(git_dir)?;
    Some(RepoEnvStamp {
        git_dir: git_dir.to_path_buf(),
        dir_id: (dm.0, dm.1),
        maintain_gen,
        replace,
        files: [
            shallow_stamp(git_dir),
            config,
            file_stamp(&git_dir.join("info/attributes")),
            file_stamp(&git_dir.join("info/grafts")),
            file_stamp(&git_dir.join("objects/info/alternates")),
        ],
    })
}

type Slot<V> = (V, usize, AtomicU64);

pub(crate) struct BoundedCache<K, V> {
    max_entries: usize,
    max_bytes: usize,
    max_entry_bytes: usize,
    clock: AtomicU64,
    state: RwLock<(HashMap<K, Slot<V>>, usize)>,
}

impl<K: Eq + Hash + Clone, V: Clone> BoundedCache<K, V> {
    pub(crate) fn new(max_entries: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
        Self {
            max_entries,
            max_bytes,
            max_entry_bytes,
            clock: AtomicU64::new(1),
            state: RwLock::new((HashMap::new(), 0)),
        }
    }

    pub(crate) fn get(&self, key: &K) -> Option<V> {
        let g = self.state.read().unwrap_or_else(|e| e.into_inner());
        let slot = g.0.get(key)?;
        slot.2.store(
            self.clock.fetch_add(1, Ordering::Relaxed),
            Ordering::Relaxed,
        );
        Some(slot.0.clone())
    }

    pub(crate) fn put(&self, key: K, val: V, bytes: usize) {
        if bytes > self.max_entry_bytes {
            return;
        }
        let tick = self.clock.fetch_add(1, Ordering::Relaxed);
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = g.0.remove(&key) {
            g.1 = g.1.saturating_sub(prev.1);
        }
        while !g.0.is_empty()
            && (g.0.len() >= self.max_entries || g.1.saturating_add(bytes) > self.max_bytes)
        {
            let v =
                g.0.iter()
                    .min_by_key(|(_, s)| s.2.load(Ordering::Relaxed))
                    .map(|(k, _)| k.clone());
            let Some(v) = v else { break };
            if let Some(r) = g.0.remove(&v) {
                g.1 = g.1.saturating_sub(r.1);
            }
        }
        g.1 = g.1.saturating_add(bytes);
        g.0.insert(key, (val, bytes, AtomicU64::new(tick)));
    }

    pub(crate) fn retain(&self, mut keep: impl FnMut(&K) -> bool) {
        let mut g = self.state.write().unwrap_or_else(|e| e.into_inner());
        let (map, total) = &mut *g;
        map.retain(|k, s| {
            keep(k) || {
                *total = total.saturating_sub(s.1);
                false
            }
        });
    }
}

type RefCacheKey = (PathBuf, String, RefKind);

fn ref_cache() -> &'static BoundedCache<RefCacheKey, (RefTableStamp, String)> {
    static C: OnceLock<BoundedCache<RefCacheKey, (RefTableStamp, String)>> = OnceLock::new();
    C.get_or_init(|| BoundedCache::new(4_096, 2 * 1024 * 1024, 16 * 1024))
}

type RefsListCache = BoundedCache<PathBuf, (RefTableStamp, Arc<Vec<Ref>>)>;

fn refs_list_cache() -> &'static RefsListCache {
    static C: OnceLock<RefsListCache> = OnceLock::new();
    C.get_or_init(|| BoundedCache::new(256, 8 * 1024 * 1024, 2 * 1024 * 1024))
}

pub(crate) fn get_cached_ref(d: &Path, rev: &str, k: RefKind, s: &RefTableStamp) -> Option<String> {
    let (cached, oid) = ref_cache().get(&(d.to_path_buf(), rev.to_string(), k))?;
    (cached == *s).then_some(oid)
}

pub(crate) fn reftable_ref_stamp(d: &Path, env: &[String], rev: &str) -> Option<RefTableStamp> {
    (env.is_empty() && is_cacheable_reftable_ref(rev))
        .then(|| reftable_stamp(d))
        .flatten()
}

pub(crate) fn put_cached_ref_if_fresh(
    d: &Path,
    rev: &str,
    k: RefKind,
    s: RefTableStamp,
    oid: String,
) {
    if !oid.is_empty() && reftable_stamp(d).as_ref() == Some(&s) {
        let cost = s.1.len() + oid.len() + rev.len() + 128;
        ref_cache().put((d.to_path_buf(), rev.to_string(), k), (s, oid), cost);
    }
}

pub(crate) fn get_cached_refs_list(d: &Path, s: &RefTableStamp) -> Option<Vec<Ref>> {
    let (cached, refs) = refs_list_cache().get(&d.to_path_buf())?;
    (cached == *s).then(|| (*refs).clone())
}

pub(crate) fn put_cached_refs_list_if_fresh(d: &Path, s: RefTableStamp, refs: Vec<Ref>) {
    if reftable_stamp(d).as_ref() == Some(&s) {
        let cost = s.1.len()
            + refs
                .iter()
                .map(|r| r.name.len() + r.oid.len() + 48)
                .sum::<usize>()
            + 128;
        refs_list_cache().put(d.to_path_buf(), (s, Arc::new(refs)), cost);
    }
}

pub(crate) fn invalidate_repo_refs(dir: &Path) {
    ref_cache().retain(|(d, _, _)| d != dir);
    replace_cache().retain(|d| d != dir);
    refs_list_cache().retain(|d| d != dir);
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum OdbOp {
    PatchDiff(String, String, usize, Option<FileStamp>),
    ListTree(String, String, u8),
    BlobPreview(String, String, usize),
    ListCommits(String, String, String, usize, usize, Option<FileStamp>),
    CommitInfo(String),
    CommitTree(String),
    PeelTree(String),
    MergeBase(String, String),
    ReadBlob(String, String),
    DiffStat(String, String, u8),
    MergeTree(String, String, String),
    ScanFullTree(String, [u8; 32]),
    ScanDelta(String, String, [u8; 32]),
}

impl OdbOp {
    pub(crate) fn pack_stamp_fresh(&self, git_dir: &Path) -> bool {
        match self {
            Self::PatchDiff(_, _, _, s) | Self::ListCommits(_, _, _, _, _, s) => {
                pack_dir_stamp(git_dir) == *s
            }
            _ => true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct OdbKey(pub(crate) RepoEnvStamp, pub(crate) OdbOp);

pub(crate) type OdbReadCache = BoundedCache<OdbKey, Arc<dyn Any + Send + Sync>>;

pub(crate) fn new_odb_cache() -> OdbReadCache {
    BoundedCache::new(2_048, 32 * 1024 * 1024, 2 * 1024 * 1024)
}

#[cfg(test)]
mod tests {
    use super::BoundedCache;

    fn total_bytes<K, V>(cache: &BoundedCache<K, V>) -> usize {
        cache.state.read().unwrap().1
    }

    #[test]
    fn bounded_cache_rejects_entry_exceeding_max_entry_bytes() {
        let cache = BoundedCache::new(4, 100, 32);
        cache.put("ok", 1, 16);
        cache.put("oversize", 99, 33);

        assert_eq!(cache.get(&"oversize"), None);
        assert_eq!(cache.get(&"ok"), Some(1));
        assert_eq!(total_bytes(&cache), 16);

        // Exact max_entry_bytes boundary is accepted.
        cache.put("exact", 2, 32);
        assert_eq!(cache.get(&"exact"), Some(2));
        assert_eq!(total_bytes(&cache), 48);

        // Oversized overwrite does not clobber or corrupt an existing key.
        cache.put("ok", 77, 33);
        assert_eq!(cache.get(&"ok"), Some(1));
        assert_eq!(total_bytes(&cache), 48);
    }

    #[test]
    fn bounded_cache_overwrite_reclaims_old_bytes_without_drift() {
        let cache = BoundedCache::new(4, 100, 100);
        cache.put("a", 1, 60);
        cache.put("b", 2, 30);
        assert_eq!(total_bytes(&cache), 90);

        // Shrinking overwrite decrements old 60-byte cost to 20.
        cache.put("a", 10, 20);
        assert_eq!(cache.get(&"a"), Some(10));
        assert_eq!(cache.get(&"b"), Some(2));
        assert_eq!(total_bytes(&cache), 50);

        // Remaining 50 bytes allow inserting "c" without evicting "a" or "b".
        cache.put("c", 3, 50);
        assert_eq!(cache.get(&"a"), Some(10));
        assert_eq!(cache.get(&"b"), Some(2));
        assert_eq!(cache.get(&"c"), Some(3));
        assert_eq!(total_bytes(&cache), 100);

        // Growing overwrite decrements old cost (50) first before checking max_bytes.
        // Total drops to 50 ("a"=20, "b"=30); 50 + 60 > 100 evicts colder "a" (20), leaving 30 + 60 = 90.
        cache.put("c", 30, 60);
        assert_eq!(cache.get(&"c"), Some(30));
        assert_eq!(cache.get(&"a"), None);
        assert_eq!(cache.get(&"b"), Some(2));
        assert_eq!(total_bytes(&cache), 90);
    }

    #[test]
    fn bounded_cache_lru_eviction_honors_get_recency_for_entries_and_bytes() {
        // Under max_entries: touching A via get() makes B the eviction victim.
        let by_entries = BoundedCache::new(2, 1_000, 100);
        by_entries.put("a", 1, 10);
        by_entries.put("b", 2, 10);
        assert_eq!(by_entries.get(&"a"), Some(1));
        by_entries.put("c", 3, 10);

        assert_eq!(by_entries.get(&"b"), None);
        assert_eq!(by_entries.get(&"a"), Some(1));
        assert_eq!(by_entries.get(&"c"), Some(3));
        assert_eq!(total_bytes(&by_entries), 20);

        // Under max_bytes: touching A via get() makes B the eviction victim.
        let by_bytes = BoundedCache::new(10, 100, 100);
        by_bytes.put("a", 1, 40);
        by_bytes.put("b", 2, 40);
        assert_eq!(by_bytes.get(&"a"), Some(1));
        by_bytes.put("c", 3, 40);

        assert_eq!(by_bytes.get(&"b"), None);
        assert_eq!(by_bytes.get(&"a"), Some(1));
        assert_eq!(by_bytes.get(&"c"), Some(3));
        assert_eq!(total_bytes(&by_bytes), 80);
    }

    #[test]
    fn bounded_cache_retain_reclaims_bytes_preventing_false_eviction() {
        let cache = BoundedCache::new(4, 100, 100);
        cache.put("keep-1", 1, 40);
        cache.put("drop-1", 2, 50);
        assert_eq!(total_bytes(&cache), 90);

        cache.retain(|k| k.starts_with("keep"));
        assert_eq!(cache.get(&"drop-1"), None);
        assert_eq!(cache.get(&"keep-1"), Some(1));
        assert_eq!(total_bytes(&cache), 40);

        // 40 + 60 == 100 fits cleanly without falsely evicting "keep-1".
        cache.put("keep-2", 3, 60);
        assert_eq!(cache.get(&"keep-1"), Some(1));
        assert_eq!(cache.get(&"keep-2"), Some(3));
        assert_eq!(total_bytes(&cache), 100);
    }
}
