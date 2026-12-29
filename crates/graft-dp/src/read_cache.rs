//! Bounded zero-staleness ref-resolution and content-addressed ODB read caches.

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
pub(crate) struct RepoEnvStamp {
    pub(crate) git_dir: PathBuf,
    dir_id: (u64, u64),
    reftable: RefTableStamp,
    shallow: Option<FileStamp>,
    config: Option<FileStamp>,
    info_attrs: Option<FileStamp>,
    pack_dir: Option<FileStamp>,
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

/// Only direct reftable-resident refs (`HEAD`, explicit `refs/...`, or plain
/// branch/tag shorthands) are safe to cache under `tables.list`.
pub(crate) fn is_cacheable_reftable_ref(rev: &str) -> bool {
    if rev == "HEAD" {
        return true;
    }
    if rev.is_empty()
        || rev.contains("..")
        || rev.bytes().any(|b| {
            b <= 0x20 || matches!(b, b'~' | b'^' | b':' | b'@' | b'\\' | b'*' | b'?' | b'[')
        })
    {
        return false;
    }
    let pseudo = rev.bytes().all(|b| b.is_ascii_uppercase() || b == b'_');
    let hex_abbrev = (4..=64).contains(&rev.len()) && rev.bytes().all(|b| b.is_ascii_hexdigit());
    rev.starts_with("refs/") || (!pseudo && !hex_abbrev)
}

/// Snapshot of repo-local inputs affecting isolated `gitexec` ODB reads.
/// Returns `None` on legacy `files`-backend repos or external config/attributes.
pub(crate) fn repo_env_stamp(git_dir: &Path) -> Option<RepoEnvStamp> {
    let dm = file_stamp(git_dir)?;
    let reftable = reftable_stamp(git_dir)?;
    let cfg_path = git_dir.join("config");
    let config = file_stamp(&cfg_path);
    if let Some(meta) = config {
        if meta.2 > 64 * 1024 {
            return None;
        }
        let lower = String::from_utf8_lossy(&fs::read(&cfg_path).ok()?).to_ascii_lowercase();
        if ["include", "attributesfile", "textconv", "external"]
            .iter()
            .any(|n| lower.contains(n))
        {
            return None;
        }
    }
    Some(RepoEnvStamp {
        git_dir: git_dir.to_path_buf(),
        dir_id: (dm.0, dm.1),
        reftable,
        shallow: shallow_stamp(git_dir),
        config,
        info_attrs: file_stamp(&git_dir.join("info").join("attributes")),
        pack_dir: file_stamp(&git_dir.join("objects").join("pack")),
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

pub(crate) fn get_cached_ref(
    dir: &Path,
    rev: &str,
    kind: RefKind,
    stamp: &RefTableStamp,
) -> Option<String> {
    let (cached, oid) = ref_cache().get(&(dir.to_path_buf(), rev.to_string(), kind))?;
    (cached == *stamp).then_some(oid)
}

pub(crate) fn reftable_ref_stamp(
    dir: &Path,
    extra_env: &[String],
    rev: &str,
) -> Option<RefTableStamp> {
    (extra_env.is_empty() && is_cacheable_reftable_ref(rev))
        .then(|| reftable_stamp(dir))
        .flatten()
}

pub(crate) fn put_cached_ref_if_fresh(
    dir: &Path,
    rev: &str,
    kind: RefKind,
    stamp: RefTableStamp,
    oid: String,
) {
    if !oid.is_empty() && reftable_stamp(dir).as_ref() == Some(&stamp) {
        let cost = stamp.1.len() + oid.len() + rev.len() + 128;
        ref_cache().put(
            (dir.to_path_buf(), rev.to_string(), kind),
            (stamp, oid),
            cost,
        );
    }
}

pub(crate) fn invalidate_repo_refs(dir: &Path) {
    ref_cache().retain(|(d, _, _)| d != dir);
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum OdbOp {
    PatchDiff(String, String, usize),
    ListTree(String, String, u8),
    BlobPreview(String, String, usize),
    ListCommits(String, String, String, usize, usize),
    CommitInfo(String),
    ReadBlob(String, String),
    ReadGitBlob(String, String, usize),
    DiffStat(String, String, u8),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct OdbKey(pub(crate) RepoEnvStamp, pub(crate) OdbOp);

impl OdbKey {
    pub(crate) fn env_stamp(&self) -> &RepoEnvStamp {
        &self.0
    }
    pub(crate) fn git_dir(&self) -> &Path {
        &self.0.git_dir
    }
}

pub(crate) type OdbReadCache = BoundedCache<OdbKey, Arc<dyn Any + Send + Sync>>;

pub(crate) fn new_odb_cache() -> OdbReadCache {
    BoundedCache::new(1_024, 24 * 1024 * 1024, 2 * 1024 * 1024)
}
