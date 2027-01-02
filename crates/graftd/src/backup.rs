//! Native atomic backup (`graftd backup`), verified restore drill
//! (`graftd restore-drill`), and production home materialization
//! (`graftd restore`). Bundles never include credential files and
//! restore drills run inside an auto-cleaned isolated scratch directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use graft_core::model::RepoModeKind;
use graft_cp::error::CpResult;
use graft_cp::store::Store;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::home;

const MANIFEST_NAME: &str = "backup-manifest.json";
const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateCounts {
    repos: usize,
    changes: usize,
    leases: usize,
    attestations: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RepoBackup {
    full_name: String,
    bundle_path: Option<String>,
    refs: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupManifest {
    schema_version: u32,
    created_at: String,
    counts: StateCounts,
    repos: Vec<RepoBackup>,
    files: BTreeMap<String, String>,
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create(tag: &str) -> Result<Self, String> {
        let nanos = graft_cp::timex::unix_nanos();
        let dir = std::env::temp_dir().join(format!("graft-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupMode {
    Backup {},
    Restore {},
    RestoreDrill {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestoreTargetPolicy {
    EmptyOrMissing {},
    OverwriteExisting {},
}

impl Default for RestoreTargetPolicy {
    fn default() -> Self {
        Self::EmptyOrMissing {}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FsckMode {
    ConnectivityOnly {},
    FullStrict {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct RestoreSummary {
    ok: bool,
    home: PathBuf,
    repos_restored: usize,
    refs_restored: usize,
    artifacts_restored: usize,
    counts: StateCounts,
}

struct StageDir(PathBuf);

impl StageDir {
    fn create_near(home_abs: &Path) -> Result<Self, String> {
        let name = format!(
            ".graft-restore-stage-{}-{}",
            std::process::id(),
            graft_cp::timex::unix_nanos()
        );
        if let Some(parent) = home_abs.parent() {
            let candidate = parent.join(&name);
            if create_private_dir_all(parent).is_ok() && create_private_dir_all(&candidate).is_ok()
            {
                return Ok(Self(candidate));
            }
        }
        if home_abs.is_dir() {
            let candidate = home_abs.join(&name);
            create_private_dir_all(&candidate)?;
            return Ok(Self(candidate));
        }
        Err(format!(
            "failed to create staging directory near {}",
            home_abs.display()
        ))
    }
}

impl Drop for StageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum BackupRepoFilter {
    All {},
    PrimaryOnly {},
    Explicit { repos: BTreeSet<String> },
}

impl Default for BackupRepoFilter {
    fn default() -> Self {
        Self::All {}
    }
}

impl BackupRepoFilter {
    fn explicit(&self) -> Option<&BTreeSet<String>> {
        match self {
            Self::Explicit { repos } => Some(repos),
            Self::All {} | Self::PrimaryOnly {} => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PostBackupVerify {
    Skip {},
    RestoreDrill {},
}

impl Default for PostBackupVerify {
    fn default() -> Self {
        Self::Skip {}
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DrillSummary {
    ok: bool,
    verified_files: usize,
    repos_verified: usize,
    refs_verified: usize,
    ancestor_checks: usize,
    counts: StateCounts,
}

#[derive(Default)]
struct Opts {
    home: Option<PathBuf>,
    out: Option<PathBuf>,
    bundle: Option<PathBuf>,
    live_home: Option<PathBuf>,
    repo_filter: BackupRepoFilter,
    post_verify: PostBackupVerify,
    keep: Option<usize>,
    target_policy: RestoreTargetPolicy,
    json: bool,
}

fn valid_repo_slug(item: &str) -> bool {
    let mut parts = item.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(ow), Some(n), None) if home::is_valid_slug(ow) && home::is_valid_slug(n)
    )
}

fn parse_opts(args: &[String], mode: BackupMode) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut i = 0;
    while i < args.len() {
        let tok = args[i].as_str();
        let trimmed = tok
            .strip_prefix("--")
            .or_else(|| tok.strip_prefix('-'))
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("unexpected positional argument: {tok}"))?;
        let (key, inline) = match trimmed.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (trimmed, None),
        };
        if key == "json" && inline.is_none() {
            o.json = true;
            i += 1;
            continue;
        }
        if key == "force" && inline.is_none() && matches!(mode, BackupMode::Restore {}) {
            o.target_policy = RestoreTargetPolicy::OverwriteExisting {};
            i += 1;
            continue;
        }
        if key == "primary-only" && inline.is_none() && matches!(mode, BackupMode::Backup {}) {
            if matches!(o.repo_filter, BackupRepoFilter::Explicit { .. }) {
                return Err("--primary-only cannot be combined with --repos".to_string());
            }
            o.repo_filter = BackupRepoFilter::PrimaryOnly {};
            i += 1;
            continue;
        }
        if key == "verify" && inline.is_none() && matches!(mode, BackupMode::Backup {}) {
            o.post_verify = PostBackupVerify::RestoreDrill {};
            i += 1;
            continue;
        }
        let val = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v.to_string());
            }
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("flag --{key} requires a value"))
        };
        match key {
            "home" if matches!(mode, BackupMode::Backup {} | BackupMode::Restore {}) => {
                o.home = Some(PathBuf::from(val(&mut i)?));
            }
            "out" if matches!(mode, BackupMode::Backup {}) => {
                o.out = Some(PathBuf::from(val(&mut i)?));
            }
            "bundle" if matches!(mode, BackupMode::Restore {} | BackupMode::RestoreDrill {}) => {
                o.bundle = Some(PathBuf::from(val(&mut i)?));
            }
            "verify-against-home" if matches!(mode, BackupMode::RestoreDrill {}) => {
                o.live_home = Some(PathBuf::from(val(&mut i)?));
            }
            "repos" if matches!(mode, BackupMode::Backup {} | BackupMode::Restore {}) => {
                if matches!(o.repo_filter, BackupRepoFilter::PrimaryOnly {}) {
                    return Err("--primary-only cannot be combined with --repos".to_string());
                }
                let mut set = BTreeSet::new();
                for item in val(&mut i)?
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    if !valid_repo_slug(item) {
                        return Err(format!("invalid --repos entry {item:?} (want owner/repo)"));
                    }
                    set.insert(item.to_string());
                }
                if set.is_empty() {
                    return Err("--repos requires at least one owner/repo".to_string());
                }
                o.repo_filter = BackupRepoFilter::Explicit { repos: set };
            }
            "keep" if matches!(mode, BackupMode::Backup {}) => {
                let raw = val(&mut i)?;
                let n = raw
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --keep value {raw:?} (want integer >= 1)"))?;
                if n == 0 {
                    return Err("--keep must be >= 1".to_string());
                }
                o.keep = Some(n);
            }
            _ => return Err(format!("unknown flag for mode: --{key}")),
        }
        i += 1;
    }
    Ok(o)
}

fn is_secret_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "admin.token" | "tokens.json" | "watchdog-webhook.url" | ".env"
    ) || lower.ends_with(".key")
        || lower.ends_with(".pem")
        || lower.ends_with(".env")
        || lower.starts_with(".env.")
}

fn rel_contains_secret(rel: &str) -> bool {
    Path::new(rel)
        .components()
        .any(|c| matches!(c, Component::Normal(s) if is_secret_name(&s.to_string_lossy())))
}

fn valid_rel(rel: &str) -> bool {
    !rel.is_empty()
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

fn cp<T>(r: CpResult<T>) -> Result<T, String> {
    r.map_err(|e| e.to_string())
}

fn git(args: &[&str]) -> Result<String, String> {
    let bin = std::env::var_os("GRAFT_REAL_GIT")
        .or_else(|| std::env::var_os("GRAFT_GIT_BIN"))
        .unwrap_or_else(|| "git".into());
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(|e| format!("spawn git: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "git {:?} exited {}: {}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    String::from_utf8(out.stdout).map_err(|e| format!("git stdout not UTF-8: {e}"))
}

fn git_bare(bare: &Path, args: &[&str]) -> Result<String, String> {
    let dir = bare.to_string_lossy().into_owned();
    let mut full = vec!["--git-dir", dir.as_str()];
    full.extend_from_slice(args);
    git(&full)
}

fn read_refs(bare: &Path) -> Result<BTreeMap<String, String>, String> {
    let raw = git_bare(bare, &["for-each-ref", "--format=%(objectname) %(refname)"])?;
    parse_oid_ref_lines(&raw)
}

fn read_bundle_heads(bundle: &Path) -> Result<BTreeMap<String, String>, String> {
    let raw = git(&["bundle", "list-heads", bundle.to_string_lossy().as_ref()])?;
    parse_oid_ref_lines(&raw)
}

fn parse_oid_ref_lines(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for line in raw.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let (oid, name) = line
            .split_once(' ')
            .ok_or_else(|| format!("unexpected ref listing line: {line:?}"))?;
        if name.starts_with("refs/") {
            out.insert(name.to_string(), oid.to_string());
        }
    }
    Ok(out)
}

fn sha256_file(path: &Path) -> Result<String, String> {
    let mut f = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for b in hasher.finalize() {
        let _ = write!(hex, "{b:02x}");
    }
    Ok(hex)
}

fn tmp_sibling(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(format!(".tmp-{}", std::process::id()));
    PathBuf::from(os)
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let dir = path.parent().ok_or("manifest path has no parent")?;
    fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let tmp = tmp_sibling(path);
    let mut f = File::create(&tmp).map_err(|e| format!("create {}: {e}", tmp.display()))?;
    f.write_all(bytes).map_err(|e| e.to_string())?;
    f.sync_all().map_err(|e| e.to_string())?;
    drop(f);
    fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn collect_files(
    root: &Path,
    rel_dir: &str,
    exts: &[&str],
    reject_special: bool,
    out: &mut Vec<(PathBuf, String)>,
) -> Result<(), String> {
    let dir = root.join(rel_dir);
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("read_dir {}: {e}", dir.display())),
    };
    let mut items = entries
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("read_dir {}: {e}", dir.display()))?;
    items.sort_by_key(|e| e.file_name());
    for entry in items {
        let name = entry.file_name().to_string_lossy().into_owned();
        let plain = entry.file_type().is_ok_and(|t| t.is_file() || t.is_dir());
        if is_secret_name(&name) || !plain {
            if reject_special {
                return Err(format!("disallowed entry in bundle: {name}"));
            }
            continue;
        }
        let rel = if rel_dir.is_empty() {
            name.clone()
        } else {
            format!("{rel_dir}/{name}")
        };
        if entry.path().is_dir() {
            collect_files(root, &rel, exts, reject_special, out)?;
        } else if exts.is_empty() || exts.iter().any(|ext| name.ends_with(ext)) {
            out.push((entry.path(), rel));
        }
    }
    Ok(())
}

fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|e| format!("chmod {mode:o} {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

fn create_private_dir_all(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|e| format!("mkdir {}: {e}", path.display()))?;
    set_mode(path, 0o700)
}

fn ensure_private_dirs(root: &Path, rel_dir: &Path) -> Result<(), String> {
    create_private_dir_all(root)?;
    let mut cur = root.to_path_buf();
    for comp in rel_dir.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            create_private_dir_all(&cur)?;
        }
    }
    Ok(())
}

fn copy_private_file(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        create_private_dir_all(parent)?;
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| format!("copy {}: {e}", src.display()))?;
    set_mode(dst, 0o600)
}

fn copy_private_into(src: &Path, dst_root: &Path, rel: &str) -> Result<(), String> {
    if let Some(parent) = Path::new(rel).parent() {
        ensure_private_dirs(dst_root, parent)?;
    }
    let dst = dst_root.join(rel);
    fs::copy(src, &dst)
        .map(|_| ())
        .map_err(|e| format!("copy {}: {e}", src.display()))?;
    set_mode(&dst, 0o600)
}

fn copy_into(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| format!("copy {}: {e}", src.display()))
}

fn read_and_validate_manifest(bundle: &Path) -> Result<BackupManifest, String> {
    let raw = fs::read(bundle.join(MANIFEST_NAME)).map_err(|e| format!("read manifest: {e}"))?;
    let manifest: BackupManifest =
        serde_json::from_slice(&raw).map_err(|e| format!("parse manifest: {e}"))?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {}",
            manifest.schema_version
        ));
    }
    Ok(manifest)
}

fn rfc3339_sort_key(raw: &str) -> String {
    let Some(body) = raw.strip_suffix('Z') else {
        return raw.to_string();
    };
    let (base, frac) = body.split_once('.').unwrap_or((body, ""));
    let mut frac9 = frac.to_string();
    if frac9.len() >= 9 {
        frac9.truncate(9);
    } else {
        frac9.push_str(&"0".repeat(9 - frac9.len()));
    }
    format!("{base}.{frac9}Z")
}

fn prune_old_backups(out: &Path, keep: usize) -> Result<usize, String> {
    let out_canon = out
        .canonicalize()
        .map_err(|e| format!("canonicalize {}: {e}", out.display()))?;
    let Some(parent) = out_canon.parent() else {
        return Ok(0);
    };
    let entries =
        fs::read_dir(parent).map_err(|e| format!("read_dir {}: {e}", parent.display()))?;
    let mut siblings = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir {}: {e}", parent.display()))?;
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let path = entry.path();
        let Ok(canon) = path.canonicalize() else {
            continue;
        };
        if canon == out_canon || !path.join(MANIFEST_NAME).is_file() {
            continue;
        }
        let Ok(manifest) = read_and_validate_manifest(&path) else {
            continue;
        };
        let dir_name = entry.file_name().to_string_lossy().into_owned();
        siblings.push((rfc3339_sort_key(&manifest.created_at), dir_name, path));
    }
    siblings.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.cmp(&a.1)));
    let mut pruned = 0usize;
    for (_, _, old) in siblings.into_iter().skip(keep.saturating_sub(1)) {
        fs::remove_dir_all(&old).map_err(|e| format!("prune {}: {e}", old.display()))?;
        pruned += 1;
    }
    Ok(pruned)
}

fn discover_bare_repos(data: &Path) -> BTreeMap<String, PathBuf> {
    let mut out = BTreeMap::new();
    if let Ok(owners) = fs::read_dir(data.join("dp-repos")) {
        for owner in owners.flatten().filter(|e| e.path().is_dir()) {
            let owner_name = owner.file_name().to_string_lossy().into_owned();
            if let Ok(repos) = fs::read_dir(owner.path()) {
                for repo in repos.flatten().filter(|e| e.path().is_dir()) {
                    let bare = repo.path().join("repo.git");
                    if bare.is_dir() {
                        out.insert(
                            format!("{owner_name}/{}", repo.file_name().to_string_lossy()),
                            bare,
                        );
                    }
                }
            }
        }
    }
    out
}

fn store_counts(store: &Store) -> Result<StateCounts, String> {
    let mut c = StateCounts {
        repos: 0,
        changes: 0,
        leases: 0,
        attestations: 0,
    };
    for r in store.list_repos() {
        c.repos += 1;
        c.changes += cp(store.list_changes(&r.owner, &r.name, None))?.len();
        c.leases += cp(store.list_leases(&r.owner, &r.name))?.len();
        c.attestations += cp(store.list_all_attestations(&r.owner, &r.name))?.len();
    }
    Ok(c)
}

fn inspect_staged_store(
    out: &Path,
    files: &BTreeMap<String, String>,
) -> Result<(StateCounts, BTreeMap<String, RepoModeKind>), String> {
    let scratch = ScratchDir::create("backup-counts")?;
    let stage_data = scratch.0.join("data");
    for rel in files
        .keys()
        .filter(|r| r.starts_with("cp-state/") || r.starts_with("cp-runtime/"))
    {
        copy_into(&out.join(rel), &stage_data.join(rel))?;
    }
    let store = Store::open(&stage_data).map_err(|e| format!("open staged CP store: {e}"))?;
    let counts = store_counts(&store)?;
    let repo_modes = store
        .list_repos()
        .into_iter()
        .map(|r| (r.full_name(), r.mode))
        .collect();
    Ok((counts, repo_modes))
}

fn filter_bare_repos(
    bare_repos: &mut BTreeMap<String, PathBuf>,
    repo_filter: &BackupRepoFilter,
    repo_modes: &BTreeMap<String, RepoModeKind>,
) -> Result<usize, String> {
    match repo_filter {
        BackupRepoFilter::All {} => Ok(0),
        BackupRepoFilter::Explicit { repos } => {
            for full in repos {
                if !bare_repos.contains_key(full) {
                    return Err(format!("--repos requested repo with no bare ODB: {full}"));
                }
            }
            bare_repos.retain(|k, _| repos.contains(k));
            Ok(0)
        }
        BackupRepoFilter::PrimaryOnly {} => {
            let mut skipped = 0usize;
            bare_repos.retain(|full, _| match repo_modes.get(full) {
                Some(RepoModeKind::Primary) => true,
                Some(RepoModeKind::ShadowReadOnly | RepoModeKind::ShadowWriteThrough) => {
                    skipped += 1;
                    false
                }
                None => false,
            });
            Ok(skipped)
        }
    }
}

fn finalize_backup_retention(
    out: &Path,
    post_verify: PostBackupVerify,
    keep: Option<usize>,
) -> Result<(bool, usize), String> {
    let verified = match post_verify {
        PostBackupVerify::RestoreDrill {} => {
            verify_restore_drill(out, None)
                .map_err(|e| format!("post-backup --verify restore-drill failed: {e}"))?;
            true
        }
        PostBackupVerify::Skip {} => false,
    };
    let pruned = if let Some(keep) = keep {
        if !verified {
            let written = read_and_validate_manifest(out)?;
            verify_bundle_files(out, &written)?;
        }
        prune_old_backups(out, keep)?
    } else {
        0
    };
    Ok((verified, pruned))
}

pub(crate) fn run_backup(args: &[String]) -> Result<(), String> {
    let o = parse_opts(args, BackupMode::Backup {})?;
    let home_dir = o.home.ok_or("--home is required")?;
    let out = o.out.ok_or("--out is required")?;
    let data = home_dir.join("data");
    if !data.is_dir() {
        return Err(format!("home data dir missing: {}", data.display()));
    }
    let mut bare_repos = discover_bare_repos(&data);
    if let BackupRepoFilter::Explicit { repos } = &o.repo_filter {
        for full in repos {
            if !bare_repos.contains_key(full) {
                return Err(format!("--repos requested repo with no bare ODB: {full}"));
            }
        }
    }
    fs::create_dir_all(&out).map_err(|e| format!("mkdir {}: {e}", out.display()))?;

    let mut sources = Vec::new();
    collect_files(&data, "cp-state", &[".json", ".jsonl"], false, &mut sources)?;
    collect_files(&data, "cp-runtime", &[".json"], false, &mut sources)?;
    for extra in ["cp-state.json", "cp-wal.jsonl"] {
        if data.join(extra).is_file() {
            sources.push((data.join(extra), extra.to_string()));
        }
    }
    for art in ["dp-artifacts", "artifacts"] {
        collect_files(&data, art, &[], false, &mut sources)?;
    }

    let mut files = BTreeMap::new();
    for (src, rel) in sources {
        let dst = out.join(&rel);
        copy_into(&src, &dst)?;
        files.insert(rel, sha256_file(&dst)?);
    }
    let (counts, repo_modes) = inspect_staged_store(&out, &files)?;
    let skipped_shadow_repos = filter_bare_repos(&mut bare_repos, &o.repo_filter, &repo_modes)?;

    for (full, bare) in &bare_repos {
        for (src, rel) in [
            (
                data.join(format!("dp-repos/{full}/epoch.meta")),
                format!("dp-repos/{full}/epoch.meta"),
            ),
            (bare.join("shallow"), format!("dp-repos/{full}/shallow")),
        ] {
            if src.is_file() && fs::metadata(&src).is_ok_and(|m| m.len() > 0) {
                let dst = out.join(&rel);
                copy_into(&src, &dst)?;
                let hash = sha256_file(&dst)?;
                files.insert(rel, hash);
            }
        }
    }

    let mut repos_meta = Vec::new();
    for (full, bare) in &bare_repos {
        let mut refs = read_refs(bare)?;
        let mut bundle_rel = None;
        if !refs.is_empty() {
            let rel = format!("bundles/{full}.bundle");
            let dst = out.join(&rel);
            fs::create_dir_all(dst.parent().expect("bundle parent")).map_err(|e| e.to_string())?;
            let tmp = tmp_sibling(&dst);
            let bundle_res = git_bare(
                bare,
                &["bundle", "create", tmp.to_string_lossy().as_ref(), "--all"],
            )
            .and_then(|_| fs::rename(&tmp, &dst).map_err(|e| format!("rename bundle: {e}")));
            if let Err(e) = bundle_res {
                let _ = fs::remove_file(&tmp);
                return Err(format!("bundle {full}: {e}"));
            }
            refs = read_bundle_heads(&dst)?;
            files.insert(rel.clone(), sha256_file(&dst)?);
            bundle_rel = Some(rel);
        }
        repos_meta.push(RepoBackup {
            full_name: full.clone(),
            bundle_path: bundle_rel,
            refs,
        });
    }

    let manifest = BackupManifest {
        schema_version: SCHEMA_VERSION,
        created_at: graft_cp::timex::now().to_rfc3339_nano_utc(),
        counts,
        repos: repos_meta,
        files,
    };
    let body = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    write_atomic(&out.join(MANIFEST_NAME), &body)?;
    let (verified, pruned_backups) = finalize_backup_retention(&out, o.post_verify, o.keep)?;
    let summary = serde_json::json!({
        "ok": true,
        "out": out,
        "repos": manifest.repos.len(),
        "skipped_shadow_repos": skipped_shadow_repos,
        "verified": verified,
        "files": manifest.files.len(),
        "pruned_backups": pruned_backups,
        "counts": manifest.counts,
    });
    let prefix = if o.json { "" } else { "backup ok: " };
    println!("{prefix}{summary}");
    Ok(())
}

pub(crate) fn run_restore(args: &[String]) -> i32 {
    let o = match parse_opts(args, BackupMode::Restore {}) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("graftd restore: {e}");
            return 1;
        }
    };
    let (Some(bundle), Some(home_dir)) = (o.bundle.clone(), o.home.clone()) else {
        let msg = if o.bundle.is_none() {
            "--bundle is required"
        } else {
            "--home is required"
        };
        eprintln!("graftd restore: {msg}");
        if o.json {
            println!("{}", serde_json::json!({"ok": false, "error": msg}));
        }
        return 1;
    };
    match run_restore_impl(
        &bundle,
        &home_dir,
        o.repo_filter.explicit(),
        o.target_policy,
    ) {
        Ok(summary) => {
            let encoded = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string());
            let prefix = if o.json { "" } else { "restore ok: " };
            println!("{prefix}{encoded}");
            0
        }
        Err(e) => {
            eprintln!("graftd restore: {e}");
            if o.json {
                println!("{}", serde_json::json!({"ok": false, "error": e}));
            }
            1
        }
    }
}

pub(crate) fn run_restore_drill(args: &[String]) -> i32 {
    let o = match parse_opts(args, BackupMode::RestoreDrill {}) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("graftd restore-drill: {e}");
            return 1;
        }
    };
    let Some(bundle) = o.bundle.clone() else {
        eprintln!("graftd restore-drill: --bundle is required");
        return 1;
    };
    match verify_restore_drill(&bundle, o.live_home.as_deref()) {
        Ok(summary) => {
            let encoded = serde_json::to_string(&summary).unwrap_or_else(|_| "{}".to_string());
            let prefix = if o.json { "" } else { "restore-drill ok: " };
            println!("{prefix}{encoded}");
            0
        }
        Err(e) => {
            eprintln!("graftd restore-drill: {e}");
            if o.json {
                println!("{}", serde_json::json!({"ok": false, "error": e}));
            }
            1
        }
    }
}

fn verify_bundle_files(bundle: &Path, manifest: &BackupManifest) -> Result<(), String> {
    let mut archived = Vec::new();
    collect_files(bundle, "", &[], true, &mut archived)?;
    let mut present = BTreeSet::new();
    for (_, rel) in archived {
        if rel != MANIFEST_NAME {
            if !valid_rel(&rel) {
                return Err(format!("invalid bundle relative path: {rel}"));
            }
            present.insert(rel);
        }
    }
    let expected: BTreeSet<String> = manifest.files.keys().cloned().collect();
    if present != expected {
        let missing: Vec<_> = expected.difference(&present).collect();
        let extra: Vec<_> = present.difference(&expected).collect();
        return Err(format!(
            "bundle file set mismatch: missing={missing:?} extra={extra:?}"
        ));
    }
    for (rel, sha) in &manifest.files {
        if !valid_rel(rel) {
            return Err(format!("invalid manifest relative path: {rel}"));
        }
        let got = sha256_file(&bundle.join(rel))?;
        if !got.eq_ignore_ascii_case(sha) {
            return Err(format!(
                "sha256 checksum mismatch for {rel}: expected {sha}, got {got}"
            ));
        }
    }
    Ok(())
}

fn materialize_bare_repo(
    bare_dir: &Path,
    bundle: &Path,
    repo: &RepoBackup,
    default_branch: Option<&str>,
    fsck: FsckMode,
) -> Result<(), String> {
    if let Some(parent) = bare_dir.parent() {
        create_private_dir_all(parent)?;
    }
    let clone_s = bare_dir.to_string_lossy().into_owned();
    if git(&["init", "--bare", "--ref-format=reftable", &clone_s]).is_err() {
        let _ = fs::remove_dir_all(bare_dir);
        git(&["init", "--bare", &clone_s])?;
    }
    let shallow_src = bundle.join(format!("dp-repos/{}/shallow", repo.full_name));
    if shallow_src.is_file() {
        copy_private_file(&shallow_src, &bare_dir.join("shallow"))?;
    }
    if let Some(rel) = &repo.bundle_path {
        let bundle_abs = bundle.join(rel).canonicalize().map_err(|e| e.to_string())?;
        let bundle_s = bundle_abs.to_string_lossy().into_owned();
        git_bare(bare_dir, &["bundle", "verify", &bundle_s])
            .map_err(|e| format!("bundle verify {rel}: {e}"))?;
        git_bare(
            bare_dir,
            &["fetch", "--force", "--no-tags", &bundle_s, "+refs/*:refs/*"],
        )
        .map_err(|e| format!("restore refs {rel}: {e}"))?;
    }
    let target_branch = default_branch
        .filter(|b| !b.is_empty())
        .or_else(|| repo.refs.contains_key("refs/heads/main").then_some("main"));
    if let Some(b) = target_branch {
        git_bare(
            bare_dir,
            &["symbolic-ref", "HEAD", &format!("refs/heads/{b}")],
        )?;
    }
    let fsck_args: &[&str] = match fsck {
        FsckMode::ConnectivityOnly {} => &["fsck", "--connectivity-only", "--no-dangling"],
        FsckMode::FullStrict {} => &["fsck", "--full", "--strict"],
    };
    git_bare(bare_dir, fsck_args).map_err(|e| format!("fsck {}: {e}", repo.full_name))?;
    let restored_refs = read_refs(bare_dir)?;
    if restored_refs != repo.refs {
        return Err(format!(
            "restored refs mismatch for {} (expected {} refs, got {} refs)",
            repo.full_name,
            repo.refs.len(),
            restored_refs.len()
        ));
    }
    Ok(())
}

fn verify_repo_bundle(scratch: &Path, bundle: &Path, repo: &RepoBackup) -> Result<(), String> {
    let clone_dir = scratch
        .join("clones")
        .join(format!("{}.git", repo.full_name));
    materialize_bare_repo(
        &clone_dir,
        bundle,
        repo,
        None,
        FsckMode::ConnectivityOnly {},
    )
}

fn validate_manifest_repos(manifest: &BackupManifest) -> Result<(), String> {
    for repo in &manifest.repos {
        if !valid_repo_slug(&repo.full_name) {
            return Err(format!("invalid repo slug in manifest: {}", repo.full_name));
        }
        match &repo.bundle_path {
            None if !repo.refs.is_empty() => {
                return Err(format!("{} has refs but no bundle_path", repo.full_name));
            }
            Some(rel) if !manifest.files.contains_key(rel) => {
                return Err(format!("{rel} missing from files checksum table"));
            }
            _ => {}
        }
    }
    Ok(())
}

fn state_file_selected(rel: &str, selected: &BTreeSet<String>) -> bool {
    let mut parts = rel.split('/');
    let (_, Some(owner), Some(file), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return true;
    };
    let stem = file.strip_suffix(".changes.jsonl").unwrap_or(file);
    let name = stem.strip_suffix(".json").unwrap_or(stem);
    selected.contains(&format!("{owner}/{stem}")) || selected.contains(&format!("{owner}/{name}"))
}

fn artifact_file_selected(rel: &str, selected: &BTreeSet<String>) -> bool {
    let mut parts = rel.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next(), parts.next()),
        (Some(_), Some(owner), Some(repo), Some(_)) if selected.contains(&format!("{owner}/{repo}"))
    )
}

fn restore_data_files(
    bundle: &Path,
    manifest: &BackupManifest,
    stage_data: &Path,
    repos_filter: Option<&BTreeSet<String>>,
) -> Result<usize, String> {
    let mut artifacts_restored = 0usize;
    for rel in manifest.files.keys() {
        if !valid_rel(rel) || rel_contains_secret(rel) {
            return Err(format!("disallowed path in backup manifest: {rel}"));
        }
        if rel.starts_with("bundles/") || rel.starts_with("dp-repos/") {
            continue;
        }
        if rel.starts_with("cp-state/") || rel.starts_with("cp-runtime/") {
            if repos_filter.is_none_or(|sel| state_file_selected(rel, sel)) {
                copy_private_into(&bundle.join(rel), stage_data, rel)?;
            }
        } else if matches!(rel.as_str(), "cp-state.json" | "cp-wal.jsonl") {
            copy_private_into(&bundle.join(rel), stage_data, rel)?;
        } else if rel.starts_with("dp-artifacts/") || rel.starts_with("artifacts/") {
            if repos_filter.is_none_or(|sel| artifact_file_selected(rel, sel)) {
                copy_private_into(&bundle.join(rel), stage_data, rel)?;
                artifacts_restored += 1;
            }
        } else {
            return Err(format!("unexpected file in backup manifest: {rel}"));
        }
    }
    Ok(artifacts_restored)
}

fn swap_staged_data(stage_data: &Path, home_abs: &Path) -> Result<(), String> {
    if !home_abs.exists() {
        create_private_dir_all(home_abs)?;
    }
    let target_data = home_abs.join("data");
    if target_data.symlink_metadata().is_ok() {
        let old_backup = home_abs.join(format!(
            ".data-pre-restore-{}-{}",
            std::process::id(),
            graft_cp::timex::unix_nanos()
        ));
        fs::rename(&target_data, &old_backup)
            .map_err(|e| format!("move existing data aside: {e}"))?;
        if let Err(e) = fs::rename(stage_data, &target_data) {
            let _ = fs::rename(&old_backup, &target_data);
            return Err(format!("move staged data into place: {e}"));
        }
        if let Ok(d) = File::open(home_abs) {
            let _ = d.sync_all();
        }
        let _ = if old_backup.symlink_metadata().is_ok_and(|m| m.is_dir()) {
            fs::remove_dir_all(&old_backup)
        } else {
            fs::remove_file(&old_backup)
        };
    } else {
        fs::rename(stage_data, &target_data)
            .map_err(|e| format!("move staged data into place: {e}"))?;
        if let Ok(d) = File::open(home_abs) {
            let _ = d.sync_all();
        }
    }
    Ok(())
}

fn run_restore_impl(
    bundle: &Path,
    target_home: &Path,
    repos_filter: Option<&BTreeSet<String>>,
    target_policy: RestoreTargetPolicy,
) -> Result<RestoreSummary, String> {
    let manifest = read_and_validate_manifest(bundle)?;
    verify_bundle_files(bundle, &manifest)?;
    validate_manifest_repos(&manifest)?;

    let available: BTreeSet<&str> = manifest
        .repos
        .iter()
        .map(|r| r.full_name.as_str())
        .collect();
    if let Some(want) = repos_filter {
        for slug in want {
            if !available.contains(slug.as_str()) {
                return Err(format!("--repos requested repo not in manifest: {slug}"));
            }
        }
    }
    let selected_repos: Vec<&RepoBackup> = manifest
        .repos
        .iter()
        .filter(|r| repos_filter.is_none_or(|want| want.contains(&r.full_name)))
        .collect();

    let home_abs = if target_home.is_absolute() {
        target_home.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("resolve cwd: {e}"))?
            .join(target_home)
    };
    let target_data = home_abs.join("data");
    match fs::symlink_metadata(&target_data) {
        Ok(meta) => {
            let occupied = !meta.is_dir()
                || fs::read_dir(&target_data)
                    .map_err(|e| format!("read_dir {}: {e}", target_data.display()))?
                    .next()
                    .is_some();
            if occupied && matches!(target_policy, RestoreTargetPolicy::EmptyOrMissing {}) {
                return Err(format!(
                    "target data dir {} already exists and is non-empty (pass --force to overwrite)",
                    target_data.display()
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("stat {}: {e}", target_data.display())),
    }

    let stage = StageDir::create_near(&home_abs)?;
    let stage_data = stage.0.join("data");
    for base in ["", "cp-state", "dp-repos", "dp-artifacts"] {
        create_private_dir_all(&stage_data.join(base))?;
    }
    let artifacts_restored = restore_data_files(bundle, &manifest, &stage_data, repos_filter)?;

    let store = Store::open(&stage_data).map_err(|e| format!("open staged CP store: {e}"))?;
    let counts = store_counts(&store)?;
    if repos_filter.is_none() && counts != manifest.counts {
        return Err(format!(
            "CP counts mismatch: manifest {:?} vs restored {:?}",
            manifest.counts, counts
        ));
    }

    let mut repos_restored = 0usize;
    let mut refs_restored = 0usize;
    for repo in selected_repos {
        let (owner, name) = repo.full_name.split_once('/').expect("validated repo slug");
        let default_branch = store.get_repo(owner, name).ok().map(|r| r.default_branch);
        let bare_dir = stage_data
            .join("dp-repos")
            .join(&repo.full_name)
            .join("repo.git");
        materialize_bare_repo(
            &bare_dir,
            bundle,
            repo,
            default_branch.as_deref(),
            FsckMode::FullStrict {},
        )?;
        let epoch_rel = format!("dp-repos/{}/epoch.meta", repo.full_name);
        if manifest.files.contains_key(&epoch_rel) {
            copy_private_into(&bundle.join(&epoch_rel), &stage_data, &epoch_rel)?;
        }
        repos_restored += 1;
        refs_restored += repo.refs.len();
    }
    drop(store);

    swap_staged_data(&stage_data, &home_abs)?;
    for sub in ["bin", "config", "logs", "tmp"] {
        let dir = home_abs.join(sub);
        if !dir.exists() {
            create_private_dir_all(&dir)?;
        }
    }

    Ok(RestoreSummary {
        ok: true,
        home: target_home.to_path_buf(),
        repos_restored,
        refs_restored,
        artifacts_restored,
        counts,
    })
}

fn verify_restore_drill(bundle: &Path, live_home: Option<&Path>) -> Result<DrillSummary, String> {
    let manifest = read_and_validate_manifest(bundle)?;
    verify_bundle_files(bundle, &manifest)?;
    validate_manifest_repos(&manifest)?;

    let scratch = ScratchDir::create("restore-drill")?;
    let restored_data = scratch.0.join("data");
    for rel in manifest.files.keys() {
        if !rel.starts_with("bundles/") {
            copy_into(&bundle.join(rel), &restored_data.join(rel))?;
        }
    }
    let store = Store::open(&restored_data).map_err(|e| format!("replay CP store: {e}"))?;
    let counts = store_counts(&store)?;
    drop(store);
    if counts != manifest.counts {
        return Err(format!(
            "CP counts mismatch: manifest {:?} vs restored {:?}",
            manifest.counts, counts
        ));
    }

    let mut refs_verified = 0usize;
    let mut bundles_verified = 0usize;
    for repo in &manifest.repos {
        if repo.bundle_path.is_none() {
            continue;
        }
        verify_repo_bundle(&scratch.0, bundle, repo)?;
        refs_verified += repo.refs.len();
        bundles_verified += 1;
    }

    let mut ancestor_checks = 0usize;
    if let Some(lh) = live_home {
        let live_data = if lh.join("data").is_dir() {
            lh.join("data")
        } else {
            lh.to_path_buf()
        };
        let live_repos = discover_bare_repos(&live_data);
        for repo in &manifest.repos {
            let live_bare = live_repos
                .get(&repo.full_name)
                .ok_or_else(|| format!("live repo missing: {}", repo.full_name))?;
            let live_refs = read_refs(live_bare)?;
            for (refname, backed_oid) in &repo.refs {
                if live_refs.get(refname) == Some(backed_oid) {
                    continue;
                }
                let Some(live_oid) = live_refs.get(refname) else {
                    return Err(format!("ref {refname} missing in live {}", repo.full_name));
                };
                git_bare(
                    live_bare,
                    &["merge-base", "--is-ancestor", backed_oid, live_oid],
                )
                .map_err(|e| {
                    format!(
                        "orphan ref {refname} {} not ancestor of live {live_oid} in {}: {e}",
                        backed_oid, repo.full_name
                    )
                })?;
                ancestor_checks += 1;
            }
        }
    }

    Ok(DrillSummary {
        ok: true,
        verified_files: manifest.files.len(),
        repos_verified: bundles_verified,
        refs_verified,
        ancestor_checks,
        counts,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    fn write_stub_manifest(dir: &Path, created_at: &str) {
        fs::create_dir_all(dir).unwrap();
        let m = BackupManifest {
            schema_version: SCHEMA_VERSION,
            created_at: created_at.to_string(),
            counts: StateCounts {
                repos: 0,
                changes: 0,
                leases: 0,
                attestations: 0,
            },
            repos: Vec::new(),
            files: BTreeMap::new(),
        };
        fs::write(dir.join(MANIFEST_NAME), serde_json::to_vec(&m).unwrap()).unwrap();
    }

    #[test]
    fn parse_opts_modes_and_validation() {
        let r = parse_opts(
            &s(&[
                "--bundle",
                "/b",
                "--home",
                "/h",
                "--repos",
                "org/a,org/b",
                "--force",
                "--json",
            ]),
            BackupMode::Restore {},
        )
        .unwrap();
        assert_eq!(r.target_policy, RestoreTargetPolicy::OverwriteExisting {});
        assert!(r.json);
        assert_eq!(r.repo_filter.explicit().unwrap().len(), 2);

        let b = parse_opts(
            &s(&[
                "--home",
                "/h",
                "--out",
                "/o",
                "--primary-only",
                "--verify",
                "--keep",
                "3",
            ]),
            BackupMode::Backup {},
        )
        .unwrap();
        assert_eq!(b.repo_filter, BackupRepoFilter::PrimaryOnly {});
        assert_eq!(b.post_verify, PostBackupVerify::RestoreDrill {});
        assert_eq!(b.keep, Some(3));
        assert!(
            parse_opts(
                &s(&["--primary-only", "--repos", "org/a"]),
                BackupMode::Backup {}
            )
            .is_err()
        );
        assert!(
            parse_opts(
                &s(&["--repos", "org/a", "--primary-only"]),
                BackupMode::Backup {}
            )
            .is_err()
        );
        assert!(parse_opts(&s(&["--primary-only"]), BackupMode::Restore {}).is_err());
        assert!(parse_opts(&s(&["--verify"]), BackupMode::RestoreDrill {}).is_err());
        assert!(parse_opts(&s(&["--primary-only=true"]), BackupMode::Backup {}).is_err());
        assert!(parse_opts(&s(&["--verify=true"]), BackupMode::Backup {}).is_err());
        assert!(parse_opts(&s(&["--keep", "0"]), BackupMode::Backup {}).is_err());
        assert!(parse_opts(&s(&["--keep", "2"]), BackupMode::Restore {}).is_err());
        assert!(parse_opts(&s(&["--force"]), BackupMode::Backup {}).is_err());
        assert!(parse_opts(&s(&["--repos", " , "]), BackupMode::Restore {}).is_err());
        assert!(parse_opts(&s(&["stray"]), BackupMode::Restore {}).is_err());
    }

    #[test]
    fn filter_bare_repos_primary_only_skips_shadows_and_handles_zero_primary() {
        let mut bare = BTreeMap::from([
            ("org/prim".into(), PathBuf::from("p")),
            ("org/sro".into(), PathBuf::from("r")),
            ("org/swt".into(), PathBuf::from("w")),
            ("org/unreg".into(), PathBuf::from("u")),
        ]);
        let modes = BTreeMap::from([
            ("org/prim".into(), RepoModeKind::Primary),
            ("org/sro".into(), RepoModeKind::ShadowReadOnly),
            ("org/swt".into(), RepoModeKind::ShadowWriteThrough),
        ]);
        let skipped =
            filter_bare_repos(&mut bare, &BackupRepoFilter::PrimaryOnly {}, &modes).unwrap();
        assert_eq!(skipped, 2);
        assert_eq!(
            bare.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["org/prim"]
        );

        let mut shadows = BTreeMap::from([("org/sro".into(), PathBuf::from("r"))]);
        let skipped2 =
            filter_bare_repos(&mut shadows, &BackupRepoFilter::PrimaryOnly {}, &modes).unwrap();
        assert_eq!(skipped2, 1);
        assert!(shadows.is_empty());
    }

    #[test]
    fn finalize_backup_retention_verify_failure_never_prunes_older_snapshots() {
        let root = ScratchDir::create("verify-guard").unwrap();
        let snap1 = root.0.join("snap-1");
        let snap2 = root.0.join("snap-2");
        let snap3 = root.0.join("snap-3");
        write_stub_manifest(&snap1, "2026-01-01T00:00:01Z");
        write_stub_manifest(&snap2, "2026-01-01T00:00:02Z");

        let rel = "bundles/org/app.bundle".to_string();
        let bad_bundle = snap3.join(&rel);
        fs::create_dir_all(bad_bundle.parent().unwrap()).unwrap();
        fs::write(&bad_bundle, b"not-a-git-bundle").unwrap();
        let bad_manifest = BackupManifest {
            schema_version: SCHEMA_VERSION,
            created_at: "2026-01-01T00:00:03Z".into(),
            counts: StateCounts {
                repos: 0,
                changes: 0,
                leases: 0,
                attestations: 0,
            },
            repos: vec![RepoBackup {
                full_name: "org/app".into(),
                bundle_path: Some(rel.clone()),
                refs: BTreeMap::new(),
            }],
            files: BTreeMap::from([(rel, sha256_file(&bad_bundle).unwrap())]),
        };
        fs::write(
            snap3.join(MANIFEST_NAME),
            serde_json::to_vec(&bad_manifest).unwrap(),
        )
        .unwrap();

        let err = finalize_backup_retention(&snap3, PostBackupVerify::RestoreDrill {}, Some(2))
            .unwrap_err();
        assert!(
            err.contains("post-backup --verify restore-drill failed"),
            "{err}"
        );
        assert!(
            snap1.exists() && snap2.exists(),
            "must never prune on failed verify"
        );

        let snap4 = root.0.join("snap-4");
        write_stub_manifest(&snap4, "2026-01-01T00:00:04Z");
        let (verified, pruned) =
            finalize_backup_retention(&snap4, PostBackupVerify::RestoreDrill {}, Some(2)).unwrap();
        assert!(verified);
        assert_eq!(pruned, 2);
        assert!(!snap1.exists() && !snap2.exists() && snap3.exists() && snap4.exists());
    }

    #[test]
    fn secret_name_filter_blocks_credentials_and_env() {
        for blocked in [
            "tokens.json",
            "admin.token",
            "watchdog-webhook.url",
            "tls.key",
            "cert.pem",
            ".env",
            "prod.env",
            ".env.local",
        ] {
            assert!(is_secret_name(blocked), "must block {blocked}");
        }
        assert!(rel_contains_secret("config/TLS.PEM"));
        for allowed in ["repo.json", "epoch.meta", "shallow", "build.log"] {
            assert!(!is_secret_name(allowed), "must allow {allowed}");
        }
    }

    #[test]
    fn rfc3339_sort_key_and_prune_old_backups_respect_unrelated_dirs() {
        assert!(
            rfc3339_sort_key("2026-01-01T00:00:01Z")
                < rfc3339_sort_key("2026-01-01T00:00:01.000000001Z")
        );
        let root = ScratchDir::create("prune-unit").unwrap();
        let snap1 = root.0.join("snap-1");
        let snap2 = root.0.join("snap-2");
        let snap3 = root.0.join("snap-3");
        let unrelated = root.0.join("unrelated");
        let bad_manifest = root.0.join("bad-manifest");
        write_stub_manifest(&snap1, "2026-01-01T00:00:01Z");
        write_stub_manifest(&snap2, "2026-01-01T00:00:02.5Z");
        // Deliberately older timestamp on `out` to verify `out` itself is never pruned.
        write_stub_manifest(&snap3, "2025-12-31T00:00:00Z");
        fs::create_dir_all(&unrelated).unwrap();
        fs::write(unrelated.join("keep.txt"), b"ok").unwrap();
        fs::create_dir_all(&bad_manifest).unwrap();
        fs::write(bad_manifest.join(MANIFEST_NAME), b"{}").unwrap();

        let pruned = prune_old_backups(&snap3, 2).unwrap();
        assert_eq!(pruned, 1);
        assert!(!snap1.exists());
        assert!(snap2.exists());
        assert!(snap3.exists());
        assert!(unrelated.join("keep.txt").is_file());
        assert!(bad_manifest.join(MANIFEST_NAME).is_file());
    }
}
