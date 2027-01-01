//! Native atomic backup (`graftd backup`) and verified restore drill
//! (`graftd restore-drill`). Bundles never include credential files and
//! restore drills run inside an auto-cleaned isolated scratch directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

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

#[derive(Default)]
struct Opts {
    home: Option<PathBuf>,
    out: Option<PathBuf>,
    bundle: Option<PathBuf>,
    live_home: Option<PathBuf>,
    repos: Option<BTreeSet<String>>,
    json: bool,
}

fn valid_repo_slug(item: &str) -> bool {
    let mut parts = item.split('/');
    matches!(
        (parts.next(), parts.next(), parts.next()),
        (Some(ow), Some(n), None) if home::is_valid_slug(ow) && home::is_valid_slug(n)
    )
}

fn parse_opts(args: &[String], drill: bool) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut i = 0;
    while i < args.len() {
        let (key, inline) = match args[i].trim_start_matches('-').split_once('=') {
            Some((k, v)) => (k.to_string(), Some(v.to_string())),
            None => (args[i].trim_start_matches('-').to_string(), None),
        };
        if key == "json" && inline.is_none() {
            o.json = true;
            i += 1;
            continue;
        }
        let val = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            *i += 1;
            args.get(*i)
                .cloned()
                .ok_or_else(|| format!("flag --{key} requires a value"))
        };
        match key.as_str() {
            "home" if !drill => o.home = Some(PathBuf::from(val(&mut i)?)),
            "out" if !drill => o.out = Some(PathBuf::from(val(&mut i)?)),
            "bundle" if drill => o.bundle = Some(PathBuf::from(val(&mut i)?)),
            "verify-against-home" if drill => o.live_home = Some(PathBuf::from(val(&mut i)?)),
            "repos" if !drill => {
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
                o.repos = Some(set);
            }
            _ => return Err(format!("unknown flag for mode: --{key}")),
        }
        i += 1;
    }
    Ok(o)
}

fn is_secret_name(name: &str) -> bool {
    matches!(name, "admin.token" | "tokens.json" | "watchdog-webhook.url") || name.ends_with(".key")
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

fn copy_into(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    fs::copy(src, dst)
        .map(|_| ())
        .map_err(|e| format!("copy {}: {e}", src.display()))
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

pub(crate) fn run_backup(args: &[String]) -> Result<(), String> {
    let o = parse_opts(args, false)?;
    let home_dir = o.home.ok_or("--home is required")?;
    let out = o.out.ok_or("--out is required")?;
    let data = home_dir.join("data");
    if !data.is_dir() {
        return Err(format!("home data dir missing: {}", data.display()));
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

    let mut bare_repos = discover_bare_repos(&data);
    if let Some(want) = &o.repos {
        for full in want {
            if !bare_repos.contains_key(full) {
                return Err(format!("--repos requested repo with no bare ODB: {full}"));
            }
        }
        bare_repos.retain(|k, _| want.contains(k));
    }

    let mut files = BTreeMap::new();
    for (src, rel) in sources {
        let dst = out.join(&rel);
        copy_into(&src, &dst)?;
        files.insert(rel, sha256_file(&dst)?);
    }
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
    drop(store);

    let manifest = BackupManifest {
        schema_version: SCHEMA_VERSION,
        created_at: graft_cp::timex::now().to_rfc3339_nano_utc(),
        counts,
        repos: repos_meta,
        files,
    };
    let body = serde_json::to_vec_pretty(&manifest).map_err(|e| e.to_string())?;
    write_atomic(&out.join(MANIFEST_NAME), &body)?;
    let summary = serde_json::json!({
        "ok": true, "out": out, "repos": manifest.repos.len(),
        "files": manifest.files.len(), "counts": manifest.counts,
    });
    let prefix = if o.json { "" } else { "backup ok: " };
    println!("{prefix}{summary}");
    Ok(())
}

pub(crate) fn run_restore_drill(args: &[String]) -> i32 {
    let o = match parse_opts(args, true) {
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
    match run_drill(&bundle, o.live_home.as_deref()) {
        Ok(summary) => {
            let prefix = if o.json { "" } else { "restore-drill ok: " };
            println!("{prefix}{summary}");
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

fn verify_repo_bundle(
    scratch: &Path,
    bundle: &Path,
    rel: &str,
    repo: &RepoBackup,
) -> Result<(), String> {
    let bundle_abs = bundle.join(rel).canonicalize().map_err(|e| e.to_string())?;
    let clone_dir = scratch
        .join("clones")
        .join(format!("{}.git", repo.full_name));
    fs::create_dir_all(clone_dir.parent().expect("clone parent")).map_err(|e| e.to_string())?;
    let clone_s = clone_dir.to_string_lossy().into_owned();
    let bundle_s = bundle_abs.to_string_lossy().into_owned();
    if git(&["init", "--bare", "--ref-format=reftable", &clone_s]).is_err() {
        let _ = fs::remove_dir_all(&clone_dir);
        git(&["init", "--bare", &clone_s])?;
    }
    let shallow_src = bundle.join(format!("dp-repos/{}/shallow", repo.full_name));
    if shallow_src.is_file() {
        copy_into(&shallow_src, &clone_dir.join("shallow"))?;
    }
    git_bare(&clone_dir, &["bundle", "verify", &bundle_s])
        .map_err(|e| format!("bundle verify {rel}: {e}"))?;
    git_bare(
        &clone_dir,
        &["fetch", "--force", "--no-tags", &bundle_s, "+refs/*:refs/*"],
    )
    .map_err(|e| format!("restore refs {rel}: {e}"))?;
    git_bare(
        &clone_dir,
        &["fsck", "--connectivity-only", "--no-dangling"],
    )
    .map_err(|e| format!("fsck {rel}: {e}"))?;
    let restored_refs = read_refs(&clone_dir)?;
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

fn run_drill(bundle: &Path, live_home: Option<&Path>) -> Result<serde_json::Value, String> {
    let raw = fs::read(bundle.join(MANIFEST_NAME)).map_err(|e| format!("read manifest: {e}"))?;
    let manifest: BackupManifest =
        serde_json::from_slice(&raw).map_err(|e| format!("parse manifest: {e}"))?;
    if manifest.schema_version != SCHEMA_VERSION {
        return Err(format!(
            "unsupported schema_version {}",
            manifest.schema_version
        ));
    }
    verify_bundle_files(bundle, &manifest)?;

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
        if !valid_repo_slug(&repo.full_name) {
            return Err(format!("invalid repo slug in manifest: {}", repo.full_name));
        }
        let Some(rel) = &repo.bundle_path else {
            if !repo.refs.is_empty() {
                return Err(format!("{} has refs but no bundle_path", repo.full_name));
            }
            continue;
        };
        if !manifest.files.contains_key(rel) {
            return Err(format!("{rel} missing from files checksum table"));
        }
        verify_repo_bundle(&scratch.0, bundle, rel, repo)?;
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

    Ok(serde_json::json!({
        "ok": true, "verified_files": manifest.files.len(), "repos_verified": bundles_verified,
        "refs_verified": refs_verified, "ancestor_checks": ancestor_checks, "counts": counts,
    }))
}
