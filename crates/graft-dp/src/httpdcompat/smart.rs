//! Smart/Dumb Git HTTP engine. Ports githttp.go's ServeSmartGit* functions:
//! shells out to the real `git` (via PATH, which resolves through the
//! graft-git overlay) exactly like the Go reference.

use std::collections::HashMap;
use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

use graft_core::http_body::{
    BodyFraming, ExpectContinue, FramedBodyReader, finish_chunked, max_git_body_bytes, query_value,
    write_chunk,
};

use crate::httpmod::{Request, http_date, write_response};
use crate::read_cache::{self, BoundedCache, FileStamp, RefTableStamp};
use crate::reply::{Reply, h};

const MAX_BUFFERED_GZIP_BYTES: u64 = 256 << 20;
const SPOOL_MEM_LIMIT: usize = 2 << 20;
const STREAM_BUF_SIZE: usize = 64 * 1024;
static SPOOL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Closed capability bit set for the Smart/Dumb Git engine. Packed into a
/// `u32` so option combinations never form a Cartesian product of booleans.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SmartFlags(u32);

impl SmartFlags {
    pub const SHOW_ALL: u32 = 1 << 0;
    pub const ALLOW_DUMB: u32 = 1 << 1;
    pub const ENFORCE_EXPORT_OK: u32 = 1 << 2;
    pub const ENFORCE_REC_PACK: u32 = 1 << 3;
    pub const FORCE_V0: u32 = 1 << 4;
    pub const SET_DEFAULT_COMMITTER: u32 = 1 << 5;
    pub const ORDERED_HEADERS: u32 = 1 << 6;

    #[must_use]
    pub const fn with(mut self, bit: u32) -> Self {
        self.0 |= bit;
        self
    }

    #[must_use]
    pub const fn has(self, bit: u32) -> bool {
        self.0 & bit != 0
    }
}

#[derive(Default, Clone)]
pub struct SmartGitOptions {
    pub flags: SmartFlags,
    pub namespace: String,
    pub extra_env: Vec<(String, String)>,
    /// Set-Cookie values emitted in the ordered response (smart_cookies).
    pub cookies: Vec<String>,
    /// Ref prefixes hidden from the advertisement when [`SmartFlags::SHOW_ALL`]
    /// is absent (production virtual ref view).
    pub hide_ref_prefixes: Vec<String>,
    /// `bundle.default.uri` advertised to bundle-uri capable clients.
    pub bundle_uri: String,
}

pub fn no_cache_headers() -> Vec<(String, String)> {
    vec![
        h("Expires", "Fri, 01 Jan 1980 00:00:00 GMT"),
        h("Pragma", "no-cache"),
        h("Cache-Control", "no-cache, max-age=0, must-revalidate"),
    ]
}

pub fn repo_accessible(git_dir: &Path, enforce_export_ok: bool) -> bool {
    if !git_dir.join("HEAD").exists() {
        return false;
    }
    if enforce_export_ok && !git_dir.join("git-daemon-export-ok").exists() {
        return false;
    }
    true
}

/// Run `git ...` inheriting the daemon environment; return stdout/status.
struct GitOut {
    status_ok: bool,
    stdout: Vec<u8>,
}

fn run_git(args: &[String], stdin: Option<&[u8]>) -> GitOut {
    let mut cmd = Command::new("git");
    cmd.args(args);
    match stdin {
        Some(data) => {
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
            let mut child = match cmd.spawn() {
                Ok(c) => c,
                Err(_) => {
                    return GitOut {
                        status_ok: false,
                        stdout: Vec::new(),
                    };
                }
            };
            let out = std::thread::scope(|s| {
                let writer = child.stdin.take().map(|mut sin| {
                    s.spawn(move || {
                        let _ = sin.write_all(data);
                    })
                });
                let res = child.wait_with_output();
                if let Some(h) = writer {
                    let _ = h.join();
                }
                res
            });
            match out {
                Ok(o) => GitOut {
                    status_ok: o.status.success(),
                    stdout: o.stdout,
                },
                Err(_) => GitOut {
                    status_ok: false,
                    stdout: Vec::new(),
                },
            }
        }
        None => match cmd.output() {
            Ok(o) => GitOut {
                status_ok: o.status.success(),
                stdout: o.stdout,
            },
            Err(_) => GitOut {
                status_ok: false,
                stdout: Vec::new(),
            },
        },
    }
}

/// Query a boolean git config; returns None when unset/error.
pub fn config_bool(git_dir: &Path, key: &str) -> Option<bool> {
    let out = run_git(
        &[
            "--git-dir".to_string(),
            git_dir.display().to_string(),
            "config".to_string(),
            "--bool".to_string(),
            key.to_string(),
        ],
        None,
    );
    if out.status_ok {
        match String::from_utf8_lossy(&out.stdout).trim() {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    } else {
        None
    }
}

const HTTP_CONFIG_CACHE_MAX_REPOS: usize = 4_096;
const GIT_CONFIG_OVERRIDE_VARS: [&str; 6] = [
    "GIT_CONFIG",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_NOSYSTEM",
];
const HTTP_CONFIG_KEYS: [&str; 4] = [
    "http.uploadpack",
    "http.receivepack",
    "http.uploadarchive",
    "http.getanyfile",
];
const CFG_UPLOAD_PACK: usize = 0;
const CFG_RECEIVE_PACK: usize = 1;
const CFG_UPLOAD_ARCHIVE: usize = 2;
const CFG_GET_ANY_FILE: usize = 3;

/// `(ino, len, mtime_sec, mtime_nsec)` stat fingerprint of a config file.
type ConfigStatStamp = (u64, u64, i64, i64);
/// Watched config files (local, global/XDG, system, plus any `[include]` / `[includeIf]` targets).
type WatchedConfigStamps = Vec<(PathBuf, Option<ConfigStatStamp>)>;
/// Cached `(watched_files_and_stamps, [uploadpack, receivepack, uploadarchive, getanyfile])`.
type CachedHttpConfig = (WatchedConfigStamps, [Option<Option<bool>>; 4]);

static HTTP_CONFIG_CACHE: OnceLock<RwLock<HashMap<PathBuf, CachedHttpConfig>>> = OnceLock::new();

fn http_config_cache() -> &'static RwLock<HashMap<PathBuf, CachedHttpConfig>> {
    HTTP_CONFIG_CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn has_git_config_env_overrides(mut has_var: impl FnMut(&str) -> bool) -> bool {
    GIT_CONFIG_OVERRIDE_VARS.iter().any(|k| has_var(k))
}

#[cfg(unix)]
fn file_stat_stamp(path: &Path) -> Option<ConfigStatStamp> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some((m.ino(), m.len(), m.mtime(), m.mtime_nsec()))
}

#[cfg(not(unix))]
fn file_stat_stamp(_path: &Path) -> Option<ConfigStatStamp> {
    None
}

fn standard_config_paths(git_dir: &Path) -> Vec<PathBuf> {
    let mut paths = vec![git_dir.join("config"), git_dir.join("config.worktree")];
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(xdg).join("git/config"));
    } else if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(home).join(".config/git/config"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        paths.push(PathBuf::from(home).join(".gitconfig"));
    }
    paths.push(PathBuf::from("/etc/gitconfig"));
    paths
}

fn resolve_include_path(origin_file: &Path, raw: &str) -> Option<PathBuf> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("~/") {
        let home = std::env::var_os("HOME").filter(|v| !v.is_empty())?;
        return Some(PathBuf::from(home).join(rest));
    }
    let p = Path::new(trimmed);
    if p.is_absolute() {
        Some(p.to_path_buf())
    } else {
        Some(origin_file.parent().unwrap_or(Path::new(".")).join(p))
    }
}

fn collect_watched_config_stamps(
    git_dir: &Path,
    base_paths: &[PathBuf],
) -> Option<WatchedConfigStamps> {
    file_stat_stamp(&git_dir.join("config"))?;
    let out = run_git(
        &[
            "--git-dir".to_string(),
            git_dir.display().to_string(),
            "config".to_string(),
            "--includes".to_string(),
            "--show-origin".to_string(),
            "--null".to_string(),
            "--list".to_string(),
        ],
        None,
    );
    if !out.status_ok {
        return None;
    }
    let mut paths = base_paths.to_vec();
    let mut push_unique = |p: PathBuf| {
        if !paths.contains(&p) {
            paths.push(p);
        }
    };
    let mut fields = out.stdout.split(|&b| b == 0);
    while let (Some(origin_raw), Some(kv_raw)) = (fields.next(), fields.next()) {
        if origin_raw.is_empty() {
            continue;
        }
        let origin_str = std::str::from_utf8(origin_raw).ok();
        let origin_file = origin_str
            .and_then(|s| s.strip_prefix("file:"))
            .map(PathBuf::from);
        if let Some(ref p) = origin_file {
            push_unique(p.clone());
        }
        if let Some(nl) = kv_raw.iter().position(|&b| b == b'\n')
            && let (Ok(key), Ok(val)) = (
                std::str::from_utf8(&kv_raw[..nl]),
                std::str::from_utf8(&kv_raw[nl + 1..]),
            )
        {
            let lower = key.to_ascii_lowercase();
            let is_include = lower == "include.path"
                || (lower.starts_with("includeif.") && lower.ends_with(".path"));
            if is_include
                && let Some(ref parent_file) = origin_file
                && let Some(target) = resolve_include_path(parent_file, val)
            {
                push_unique(target);
            }
        }
    }
    Some(
        paths
            .into_iter()
            .map(|p| {
                let st = file_stat_stamp(&p);
                (p, st)
            })
            .collect(),
    )
}

fn watched_stamps_match(watched: &WatchedConfigStamps, base_paths: &[PathBuf]) -> bool {
    watched.len() >= base_paths.len()
        && watched
            .iter()
            .zip(base_paths)
            .all(|((p, _), base)| p == base)
        && watched
            .iter()
            .all(|(p, expected)| file_stat_stamp(p) == *expected)
}

fn cached_http_config_bool(git_dir: &Path, idx: usize) -> Option<bool> {
    let key = HTTP_CONFIG_KEYS[idx];
    if !cfg!(unix) || has_git_config_env_overrides(|k| std::env::var_os(k).is_some()) {
        return config_bool(git_dir, key);
    }
    let base_paths = standard_config_paths(git_dir);
    if let Some(val) = http_config_cache()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(git_dir)
        .filter(|e| watched_stamps_match(&e.0, &base_paths))
        .and_then(|e| e.1[idx])
    {
        return val;
    }
    let Some(watched) = collect_watched_config_stamps(git_dir, &base_paths) else {
        return config_bool(git_dir, key);
    };
    let val = config_bool(git_dir, key);
    let mut cache = http_config_cache()
        .write()
        .unwrap_or_else(|e| e.into_inner());
    if !cache.contains_key(git_dir) && cache.len() >= HTTP_CONFIG_CACHE_MAX_REPOS {
        cache.clear();
    }
    let entry = cache
        .entry(git_dir.to_path_buf())
        .or_insert_with(|| (watched.clone(), [None; 4]));
    if entry.0 != watched {
        *entry = (watched, [None; 4]);
    }
    entry.1[idx] = Some(val);
    val
}

pub fn get_any_file_enabled(git_dir: &Path) -> bool {
    cached_http_config_bool(git_dir, CFG_GET_ANY_FILE) != Some(false)
}

pub fn service_enabled(git_dir: &Path, service: &str, enforce_rec_pack: bool) -> bool {
    match service {
        "git-upload-pack" => cached_http_config_bool(git_dir, CFG_UPLOAD_PACK) != Some(false),
        "git-receive-pack" => {
            cached_http_config_bool(git_dir, CFG_RECEIVE_PACK).unwrap_or(!enforce_rec_pack)
        }
        "git-upload-archive" => {
            cached_http_config_bool(git_dir, CFG_UPLOAD_ARCHIVE).unwrap_or(!enforce_rec_pack)
        }
        _ => false,
    }
}

/// Build the `git <subcmd> ...` argument prefix, mirroring
/// `buildGitServiceArgs`: `-c` overrides precede the subcommand. The exact
/// hideRefs/bundle `-c` pairs come from the single shared
/// [`crate::gitexec::service_config_args`] builder used by SSH too (#10).
fn build_service_args(subcmd: &str, opts: &SmartGitOptions) -> Vec<String> {
    let mut args = crate::gitexec::service_config_args(
        subcmd,
        &opts.hide_ref_prefixes,
        opts.flags.has(SmartFlags::SHOW_ALL),
        &opts.bundle_uri,
    );
    args.push(subcmd.to_string());
    args
}

fn host_from_remote(remote: &str) -> String {
    // remote is `ip:port` or `[::1]:port`.
    if let Some(rest) = remote.strip_prefix('[')
        && let Some(end) = rest.find(']')
    {
        return rest[..end].to_string();
    }
    if let Some((h, _)) = remote.rsplit_once(':')
        && !h.is_empty()
    {
        return h.to_string();
    }
    "127.0.0.1".to_string()
}

/// Build the extra environment assignments for a smart git invocation (ports
/// buildGitHTTPEnv). Keys that must be removed from the inherited environment
/// are handled by [`apply_env`].
pub fn build_http_env(req: &Request, opts: &SmartGitOptions) -> Vec<(String, String)> {
    let mut set: Vec<(String, String)> = Vec::new();

    if !opts.flags.has(SmartFlags::FORCE_V0)
        && let Some(gp) = req.header("Git-Protocol")
    {
        set.push(("GIT_PROTOCOL".to_string(), gp.to_string()));
    }
    if let Some(al) = req.header("Accept-Language") {
        set.push(("HTTP_ACCEPT_LANGUAGE".to_string(), al.to_string()));
    }
    if !opts.namespace.is_empty() {
        set.push(("GIT_NAMESPACE".to_string(), opts.namespace.clone()));
    }

    let user = req.basic_auth().map(|(u, _)| u).unwrap_or_default();
    if !user.is_empty() {
        set.push(("REMOTE_USER".to_string(), user.clone()));
    }
    if opts.flags.has(SmartFlags::SET_DEFAULT_COMMITTER) {
        let name = if user.is_empty() {
            "anonymous".to_string()
        } else {
            user
        };
        let host = host_from_remote(&req.remote);
        set.push(("GIT_COMMITTER_NAME".to_string(), name.clone()));
        set.push((
            "GIT_COMMITTER_EMAIL".to_string(),
            format!("{name}@http.{host}"),
        ));
    }
    set.extend(opts.extra_env.iter().cloned());
    set
}

/// Apply HTTP env customizations to a Command inheriting the parent env.
fn apply_env(cmd: &mut Command, req: &Request, opts: &SmartGitOptions) {
    if opts.flags.has(SmartFlags::FORCE_V0) {
        cmd.env_remove("GIT_PROTOCOL");
    }
    if opts.flags.has(SmartFlags::SET_DEFAULT_COMMITTER) {
        cmd.env_remove("GIT_COMMITTER_NAME");
        cmd.env_remove("GIT_COMMITTER_EMAIL");
    }
    for (k, v) in build_http_env(req, opts) {
        cmd.env(k, v);
    }
}

/// Exact git-http-backend.c wire ordering for smart responses.
fn ordered_smart(content_type: &str, body: &[u8], cookies: &[String]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(body.len() + 256);
    out.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    out.extend_from_slice(b"Expires: Fri, 01 Jan 1980 00:00:00 GMT\r\n");
    out.extend_from_slice(b"Pragma: no-cache\r\n");
    out.extend_from_slice(b"Cache-Control: no-cache, max-age=0, must-revalidate\r\n");
    for c in cookies {
        out.extend_from_slice(format!("Set-Cookie: {c}\r\n").as_bytes());
    }
    out.extend_from_slice(format!("Content-Type: {content_type}\r\n").as_bytes());
    out.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    out.extend_from_slice(body);
    out
}

/// Build the final 200 smart reply, either as an exact ordered raw response
/// (compat conformance) or as a structured buffered reply (production DP).
fn smart_reply(content_type: &str, body: &[u8], opts: &SmartGitOptions) -> Reply {
    if opts.flags.has(SmartFlags::ORDERED_HEADERS) {
        let raw = ordered_smart(content_type, body, &opts.cookies);
        return Reply::raw(raw, 200, body.len());
    }
    let mut headers = no_cache_headers();
    headers.push(h("Content-Type", content_type));
    Reply::buf(200, headers, body.to_vec())
}

fn http_error(message: &str) -> Reply {
    let body = format!("{message}\n");
    let mut headers = vec![
        h("Content-Type", "text/plain; charset=utf-8"),
        h("X-Content-Type-Options", "nosniff"),
    ];
    headers.extend(no_cache_headers());
    Reply::buf(500, headers, body.into_bytes())
}

type InfoRefsKey = (
    PathBuf,
    RefTableStamp,
    Option<FileStamp>,
    String,
    u8,
    Vec<String>,
    String,
);

type InfoRefsVal = (WatchedConfigStamps, Arc<Vec<u8>>);
type InfoRefsCache = BoundedCache<InfoRefsKey, InfoRefsVal>;

fn info_refs_cache() -> &'static InfoRefsCache {
    static CACHE: OnceLock<InfoRefsCache> = OnceLock::new();
    CACHE.get_or_init(|| BoundedCache::new(256, 8 * 1024 * 1024, 2 * 1024 * 1024))
}

fn build_info_refs_cache_key(
    req: &Request,
    git_dir: &Path,
    service: &str,
    opts: &SmartGitOptions,
) -> Option<(InfoRefsKey, Vec<PathBuf>)> {
    if service != "git-upload-pack"
        || !cfg!(unix)
        || opts.extra_env.iter().any(|(k, _)| !k.starts_with("GRAFT_"))
        || !opts.namespace.is_empty()
        || req.header("Accept-Language").is_some()
        || has_git_config_env_overrides(|k| std::env::var_os(k).is_some())
    {
        return None;
    }
    let ref_stamp = read_cache::reftable_stamp(git_dir)?;
    let force_v0 = opts.flags.has(SmartFlags::FORCE_V0);
    let flags = u8::from(force_v0) | (u8::from(opts.flags.has(SmartFlags::SHOW_ALL)) << 1);
    let proto = if force_v0 {
        ""
    } else {
        req.header("Git-Protocol").unwrap_or("")
    };
    Some((
        (
            git_dir.to_path_buf(),
            ref_stamp,
            read_cache::shallow_stamp(git_dir),
            proto.to_string(),
            flags,
            opts.hide_ref_prefixes.clone(),
            opts.bundle_uri.clone(),
        ),
        standard_config_paths(git_dir),
    ))
}

fn reusable_watched_config_stamps(git_dir: &Path, bp: &[PathBuf]) -> Option<WatchedConfigStamps> {
    let hit = http_config_cache()
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .get(git_dir)
        .filter(|e| watched_stamps_match(&e.0, bp))
        .map(|e| e.0.clone());
    hit.or_else(|| collect_watched_config_stamps(git_dir, bp))
}

/// GET /.../info/refs.
pub fn serve_info_refs(req: &Request, git_dir: &Path, opts: &SmartGitOptions) -> Reply {
    if !repo_accessible(git_dir, opts.flags.has(SmartFlags::ENFORCE_EXPORT_OK)) {
        let headers = no_cache_headers();
        return Reply::buf(404, headers, Vec::new());
    }

    let service = query_value(&req.raw_query, "service").unwrap_or("");
    if service.is_empty() {
        if opts.flags.has(SmartFlags::ALLOW_DUMB) {
            return serve_dumb_info_refs(req, git_dir, opts);
        }
        let mut headers = vec![
            h("Content-Type", "text/plain; charset=utf-8"),
            h("X-Content-Type-Options", "nosniff"),
        ];
        headers.extend(no_cache_headers());
        return Reply::buf(
            403,
            headers,
            "missing service parameter\n".as_bytes().to_vec(),
        );
    }
    if !matches!(
        service,
        "git-upload-pack" | "git-receive-pack" | "git-upload-archive"
    ) {
        let mut headers = vec![
            h("Content-Type", "text/plain; charset=utf-8"),
            h("X-Content-Type-Options", "nosniff"),
        ];
        headers.extend(no_cache_headers());
        return Reply::buf(
            403,
            headers,
            "unsupported git service\n".as_bytes().to_vec(),
        );
    }
    if !service_enabled(
        git_dir,
        service,
        opts.flags.has(SmartFlags::ENFORCE_REC_PACK),
    ) {
        return Reply::buf(403, no_cache_headers(), Vec::new());
    }

    let content_type = format!("application/x-{service}-advertisement");
    let cache_lookup = build_info_refs_cache_key(req, git_dir, service, opts);
    if let Some((ref key, ref base_paths)) = cache_lookup
        && let Some((watched_cfg, cached)) = info_refs_cache().get(key)
        && watched_stamps_match(&watched_cfg, base_paths)
    {
        return smart_reply(&content_type, &cached, opts);
    }
    let pre_watched = cache_lookup
        .as_ref()
        .and_then(|(_, bp)| reusable_watched_config_stamps(git_dir, bp));

    let subcmd = service.trim_start_matches("git-");
    let mut args = build_service_args(subcmd, opts);
    if subcmd == "upload-archive" {
        args.push(git_dir.display().to_string());
    } else {
        args.push("--http-backend-info-refs".to_string());
        args.push(git_dir.display().to_string());
    }

    let mut cmd = Command::new("git");
    cmd.args(&args);
    apply_env(&mut cmd, req, opts);
    let out = match cmd.output() {
        Ok(o) => GitOut {
            status_ok: o.status.success(),
            stdout: o.stdout,
        },
        Err(_) => GitOut {
            status_ok: false,
            stdout: Vec::new(),
        },
    };

    let git_out = if out.status_ok {
        out.stdout
    } else {
        // Fallback to --stateless-rpc --advertise-refs.
        let mut fb = build_service_args(subcmd, opts);
        fb.push("--stateless-rpc".to_string());
        fb.push("--advertise-refs".to_string());
        fb.push(git_dir.display().to_string());
        let mut cmd2 = Command::new("git");
        cmd2.args(&fb);
        apply_env(&mut cmd2, req, opts);
        match cmd2.output() {
            Ok(o) if o.status.success() => o.stdout,
            Ok(o) => {
                return http_error(&format!(
                    "git {subcmd} failed: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ));
            }
            Err(e) => return http_error(&format!("git {subcmd} failed: {e}")),
        }
    };

    let preamble = format!("# service={service}\n");
    let mut body: Vec<u8> = Vec::with_capacity(git_out.len() + preamble.len() + 8);
    let len_field = preamble.len() + 4;
    body.extend_from_slice(format!("{len_field:04x}").as_bytes());
    body.extend_from_slice(preamble.as_bytes());
    body.extend_from_slice(b"0000");
    body.extend_from_slice(&git_out);

    if let Some((key, base_paths)) = cache_lookup
        && let Some(watched_cfg) = pre_watched
        && watched_stamps_match(&watched_cfg, &base_paths)
        && read_cache::reftable_stamp(git_dir).as_ref() == Some(&key.1)
        && read_cache::shallow_stamp(git_dir) == key.2
    {
        let bytes = body.len() + 256;
        info_refs_cache().put(key, (watched_cfg, Arc::new(body.clone())), bytes);
    }

    smart_reply(&content_type, &body, opts)
}

/// Maximum `git-upload-pack` request body buffered for read-through pull-on-miss
/// inspection. Requests larger than this stream straight through untouched.
const MAX_READ_THROUGH_INSPECT_BYTES: usize = 256 * 1024;
/// Upper bound on distinct wanted OIDs/refs fetched per upload-pack request.
const MAX_READ_THROUGH_WANTS: usize = 32;
const READ_THROUGH_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(15);
const READ_THROUGH_TOTAL_BUDGET: Duration = Duration::from_secs(25);
const READ_THROUGH_NEG_CACHE_TTL: Duration = Duration::from_secs(60);
const READ_THROUGH_NEG_CACHE_MAX: usize = 4096;

fn read_through_neg_cache() -> &'static RwLock<HashMap<(PathBuf, String), Instant>> {
    static CACHE: OnceLock<RwLock<HashMap<(PathBuf, String), Instant>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

fn is_neg_cached(git_dir: &Path, key: &str, now: Instant) -> bool {
    let guard = read_through_neg_cache()
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard
        .get(&(git_dir.to_path_buf(), key.to_string()))
        .is_some_and(|exp| *exp > now)
}

fn record_neg_cache(git_dir: &Path, keys: &[String], now: Instant) {
    if keys.is_empty() {
        return;
    }
    let exp = now + READ_THROUGH_NEG_CACHE_TTL;
    let mut guard = read_through_neg_cache()
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() + keys.len() > READ_THROUGH_NEG_CACHE_MAX {
        guard.retain(|_, v| *v > now);
        if guard.len() + keys.len() > READ_THROUGH_NEG_CACHE_MAX {
            guard.clear();
        }
    }
    for k in keys {
        guard.insert((git_dir.to_path_buf(), k.clone()), exp);
    }
}

fn is_safe_read_through_ref(r: &str, hide_prefixes: &[String], show_all: bool) -> bool {
    if r.is_empty()
        || r.len() > 256
        || r.ends_with('/')
        || r.starts_with('-')
        || r.contains("..")
        || r.contains("@{")
        || r.bytes().any(|b| {
            b <= b' ' || b == 0x7f || matches!(b, b'*' | b'?' | b'[' | b'~' | b'^' | b':' | b'\\')
        })
    {
        return false;
    }
    if r.starts_with("refs/graft/")
        || (!show_all && crate::gitexec::is_hidden_ref_name(r, hide_prefixes))
    {
        return false;
    }
    if let Some(rest) = r.strip_prefix("refs/pull/") {
        if let Some((num, tail)) = rest.split_once('/') {
            return !num.is_empty()
                && num.bytes().all(|b| b.is_ascii_digit())
                && matches!(tail, "head" | "merge");
        }
        return false;
    }
    r.strip_prefix("refs/heads/")
        .is_some_and(|s| !s.is_empty() && !s.starts_with("refs/"))
        || r.strip_prefix("refs/tags/")
            .is_some_and(|s| !s.is_empty() && !s.starts_with("refs/"))
}

/// Extract wanted OIDs and explicit refs from a Git Smart HTTP v0/v1 or v2
/// `git-upload-pack` request payload.
pub(crate) fn parse_upload_pack_wants(body: &[u8]) -> (Vec<String>, Vec<String>) {
    let mut oids = Vec::new();
    let mut refs = Vec::new();
    let mut pos = 0usize;
    let mut is_ls_refs = false;
    while pos + 4 <= body.len() && oids.len() + refs.len() < MAX_READ_THROUGH_WANTS {
        let Ok(len_str) = std::str::from_utf8(&body[pos..pos + 4]) else {
            break;
        };
        let Ok(pkt_len) = usize::from_str_radix(len_str, 16) else {
            break;
        };
        if pkt_len <= 2 {
            pos += 4;
            continue;
        }
        if pkt_len < 4 || pos + pkt_len > body.len() {
            break;
        }
        let line = std::str::from_utf8(&body[pos + 4..pos + pkt_len])
            .unwrap_or("")
            .trim_end_matches(['\r', '\n']);
        pos += pkt_len;
        if line == "command=ls-refs" {
            is_ls_refs = true;
            continue;
        }
        if line == "command=fetch" {
            is_ls_refs = false;
            continue;
        }
        if let Some(rest) = line.strip_prefix("want ") {
            let tok = rest.split([' ', '\0']).next().unwrap_or("");
            if crate::gitexec::is_hex_oid(tok) && !oids.iter().any(|x| x == tok) {
                oids.push(tok.to_string());
            }
        } else if let Some(r) = line.strip_prefix("want-ref ") {
            let tok = r.trim();
            if !tok.is_empty() && !refs.iter().any(|x| x == tok) {
                refs.push(tok.to_string());
            }
        } else if is_ls_refs && let Some(r) = line.strip_prefix("ref-prefix ") {
            let tok = r.trim();
            if !tok.is_empty() && !tok.ends_with('/') && !refs.iter().any(|x| x == tok) {
                refs.push(tok.to_string());
            }
        }
    }
    (oids, refs)
}

fn wait_child_timeout(child: &mut std::process::Child, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => return st.success(),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

/// On-demand read-through pull-on-miss for shadow mirrors: if a `git-upload-pack`
/// request asks for an OID or explicit ref not yet in `git_dir`, coalesce under
/// the shared per-repo lock and fetch only the missing delta from `upstream`,
/// with batch existence checks, a 60s negative cache, and a bounded total budget.
fn ensure_read_through_objects(
    git_dir: &Path,
    upstream: &str,
    opts: &SmartGitOptions,
    body: &[u8],
) {
    if upstream.is_empty() || body.is_empty() {
        return;
    }
    let (raw_oids, raw_refs) = parse_upload_pack_wants(body);
    if raw_oids.is_empty() && raw_refs.is_empty() {
        return;
    }
    let now = Instant::now();
    let dir = git_dir.display().to_string();
    let show_all = opts.flags.has(SmartFlags::SHOW_ALL);
    let oids: Vec<String> = raw_oids
        .into_iter()
        .filter(|o| !is_neg_cached(git_dir, o, now))
        .collect();
    let safe_refs: Vec<String> = raw_refs
        .into_iter()
        .filter(|r| {
            is_safe_read_through_ref(r, &opts.hide_ref_prefixes, show_all)
                && !is_neg_cached(git_dir, r, now)
        })
        .collect();
    if oids.is_empty() && safe_refs.is_empty() {
        return;
    }
    let miss_oids = crate::gitexec::batch_missing_objects(&dir, &oids);
    let miss_refs = crate::gitexec::batch_missing_refs(&dir, &safe_refs);
    if miss_oids.is_empty() && miss_refs.is_empty() {
        return;
    }
    let lock = crate::gitexec::repo_op_lock(git_dir);
    let _guard = lock
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let now = Instant::now();
    let oids: Vec<String> = miss_oids
        .into_iter()
        .filter(|o| !is_neg_cached(git_dir, o, now))
        .collect();
    let refs: Vec<String> = miss_refs
        .into_iter()
        .filter(|r| !is_neg_cached(git_dir, r, now))
        .collect();
    let miss_oids = crate::gitexec::batch_missing_objects(&dir, &oids);
    let miss_refs = crate::gitexec::batch_missing_refs(&dir, &refs);
    if miss_oids.is_empty() && miss_refs.is_empty() {
        return;
    }
    let Ok(prefix) = crate::gitexec::network_git_prefix(upstream) else {
        return;
    };
    let deadline = Instant::now() + READ_THROUGH_TOTAL_BUDGET;
    let run_fetch = |specs: &[String]| -> bool {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            return false;
        };
        if rem.is_zero() {
            return false;
        }
        let mut cmd = Command::new("git");
        cmd.args(["--git-dir", &dir])
            .args(&prefix)
            .args(["fetch", "--no-tags", upstream])
            .args(specs)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        cmd.spawn()
            .is_ok_and(|mut c| wait_child_timeout(&mut c, rem.min(READ_THROUGH_ATTEMPT_TIMEOUT)))
    };

    // Fetch refs and OIDs separately so one speculative `ls-refs` candidate never
    // sabotages an exact OID fetch.
    if !miss_refs.is_empty() {
        let refspecs: Vec<String> = miss_refs.iter().map(|r| format!("+{r}:{r}")).collect();
        if !run_fetch(&refspecs) && refspecs.len() > 1 {
            for spec in &refspecs {
                if Instant::now() >= deadline {
                    break;
                }
                let _ = run_fetch(std::slice::from_ref(spec));
            }
        }
    }
    if !miss_oids.is_empty()
        && Instant::now() < deadline
        && !run_fetch(&miss_oids)
        && miss_oids.len() > 1
    {
        for oid in &miss_oids {
            if Instant::now() >= deadline {
                break;
            }
            let _ = run_fetch(std::slice::from_ref(oid));
        }
    }

    let still_missing_oids = crate::gitexec::batch_missing_objects(&dir, &miss_oids);
    let still_missing_refs = crate::gitexec::batch_missing_refs(&dir, &miss_refs);
    let done_now = Instant::now();
    record_neg_cache(git_dir, &still_missing_oids, done_now);
    record_neg_cache(git_dir, &still_missing_refs, done_now);

    if !miss_oids.is_empty() {
        let missing_set: std::collections::HashSet<&str> =
            still_missing_oids.iter().map(String::as_str).collect();
        let unix_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let mut updates = String::new();
        for oid in &miss_oids {
            if !missing_set.contains(oid.as_str()) {
                updates.push_str(&format!(
                    "update refs/graft/ondemand/{unix_ts}-{oid} {oid}\n"
                ));
            }
        }
        if !updates.is_empty()
            && let Ok(mut child) = Command::new("git")
                .args(["--git-dir", &dir, "update-ref", "--stdin"])
                .env("GIT_TERMINAL_PROMPT", "0")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
        {
            if let Some(mut sin) = child.stdin.take() {
                let _ = sin.write_all(updates.as_bytes());
            }
            let _ = child.wait();
        }
    }
}

/// POST /.../git-{upload-pack,receive-pack,upload-archive}.
pub fn serve_rpc(req: &Request, git_dir: &Path, service: &str, opts: &SmartGitOptions) -> Reply {
    serve_rpc_read_through(req, git_dir, service, opts, "")
}

/// POST /.../git-* with optional shadow read-through upstream pull-on-miss.
pub fn serve_rpc_read_through(
    req: &Request,
    git_dir: &Path,
    service: &str,
    opts: &SmartGitOptions,
    read_through_upstream: &str,
) -> Reply {
    if !req.method.eq_ignore_ascii_case("POST") {
        let mut headers = vec![
            h("Content-Type", "text/plain; charset=utf-8"),
            h("X-Content-Type-Options", "nosniff"),
        ];
        headers.extend(no_cache_headers());
        return Reply::buf(405, headers, "method not allowed\n".as_bytes().to_vec());
    }
    if !repo_accessible(git_dir, opts.flags.has(SmartFlags::ENFORCE_EXPORT_OK)) {
        return Reply::buf(404, no_cache_headers(), Vec::new());
    }
    if !service_enabled(
        git_dir,
        service,
        opts.flags.has(SmartFlags::ENFORCE_REC_PACK),
    ) {
        return Reply::buf(403, no_cache_headers(), Vec::new());
    }

    // Optional gzip request decompression (bounded to prevent gzip bombs).
    let archive_request = service == "git-upload-archive";
    let archive_limit = crate::gitexec::MAX_ARCHIVE_REQUEST_BYTES as u64;
    if archive_request && req.body.len() as u64 > archive_limit {
        let mut headers = vec![
            h("Content-Type", "text/plain; charset=utf-8"),
            h("X-Content-Type-Options", "nosniff"),
        ];
        headers.extend(no_cache_headers());
        return Reply::buf(413, headers, "request body too large\n".as_bytes().to_vec());
    }
    let decode_limit = if archive_request {
        archive_limit
    } else {
        MAX_BUFFERED_GZIP_BYTES
    };
    let mut body: Vec<u8> = req.body.clone();
    if req
        .header("Content-Encoding")
        .map(|v| v.eq_ignore_ascii_case("gzip"))
        .unwrap_or(false)
    {
        use flate2::read::GzDecoder;
        let dec = GzDecoder::new(&req.body[..]);
        let mut limited = dec.take(decode_limit + 1);
        let mut decoded = Vec::new();
        if limited.read_to_end(&mut decoded).is_err() {
            let mut headers = vec![
                h("Content-Type", "text/plain; charset=utf-8"),
                h("X-Content-Type-Options", "nosniff"),
            ];
            headers.extend(no_cache_headers());
            return Reply::buf(400, headers, "invalid gzip body\n".as_bytes().to_vec());
        }
        if decoded.len() as u64 > decode_limit {
            let mut headers = vec![
                h("Content-Type", "text/plain; charset=utf-8"),
                h("X-Content-Type-Options", "nosniff"),
            ];
            headers.extend(no_cache_headers());
            return Reply::buf(413, headers, "request body too large\n".as_bytes().to_vec());
        }
        body = decoded;
    }
    if archive_request
        && !opts.flags.has(SmartFlags::SHOW_ALL)
        && let Some(reason) =
            crate::gitexec::upload_archive_hidden_ref_in(git_dir, &body, &opts.hide_ref_prefixes)
    {
        let mut headers = vec![
            h("Content-Type", "text/plain; charset=utf-8"),
            h("X-Content-Type-Options", "nosniff"),
        ];
        headers.extend(no_cache_headers());
        return Reply::buf(403, headers, format!("{reason}\n").into_bytes());
    }
    if service == "git-upload-pack" && !read_through_upstream.is_empty() {
        ensure_read_through_objects(git_dir, read_through_upstream, opts, &body);
    }

    let subcmd = service.trim_start_matches("git-");
    let mut args = build_service_args(subcmd, opts);
    if service != "git-upload-archive" {
        args.push("--stateless-rpc".to_string());
    }
    args.push(git_dir.display().to_string());

    let mut cmd = Command::new("git");
    cmd.args(&args);
    apply_env(&mut cmd, req, opts);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return http_error(&e.to_string()),
    };
    let output = std::thread::scope(|s| {
        let writer = child.stdin.take().map(|mut sin| {
            let payload = &body;
            s.spawn(move || {
                let _ = sin.write_all(payload);
            })
        });
        let res = child.wait_with_output();
        if let Some(h) = writer {
            let _ = h.join();
        }
        res
    });
    let output = match output {
        Ok(o) => o,
        Err(e) => return http_error(&e.to_string()),
    };
    // The reference ignores the exit status and relays whatever git emitted;
    // protocol-level errors are carried in the pkt-line stream.
    let stdout = output.stdout;

    let content_type = format!("application/x-{service}-result");
    smart_reply(&content_type, &stdout, opts)
}

/// Bounded buffer that keeps small pre-EOF git stdout in RAM (<= 2 MiB) and
/// spills to an auto-cleaned temporary file if a hook or upload-pack emits
/// heavily before stdin closes, preventing both pipe deadlocks and OOM.
struct OutSpool {
    mem: Vec<u8>,
    file: Option<(File, PathBuf)>,
}

impl OutSpool {
    fn new() -> Self {
        Self {
            mem: Vec::new(),
            file: None,
        }
    }

    fn push(&mut self, data: &[u8]) -> io::Result<()> {
        if let Some((ref mut f, _)) = self.file {
            return f.write_all(data);
        }
        if self.mem.len().saturating_add(data.len()) <= SPOOL_MEM_LIMIT {
            self.mem.extend_from_slice(data);
            return Ok(());
        }
        let seq = SPOOL_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("graft-rpc-spool-{}-{seq}.tmp", std::process::id()));
        let mut opts = File::options();
        opts.create_new(true).read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&path)?;
        f.write_all(&self.mem)?;
        self.mem.clear();
        self.mem.shrink_to_fit();
        f.write_all(data)?;
        self.file = Some((f, path));
        Ok(())
    }

    fn write_chunks<W: Write>(&mut self, out: &mut W) -> io::Result<()> {
        if !self.mem.is_empty() {
            write_chunk(out, &self.mem)?;
        }
        if let Some((ref mut f, _)) = self.file {
            f.seek(SeekFrom::Start(0))?;
            let mut buf = [0u8; STREAM_BUF_SIZE];
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                write_chunk(out, &buf[..n])?;
            }
        }
        Ok(())
    }
}

impl Drop for OutSpool {
    fn drop(&mut self) {
        if let Some((f, path)) = self.file.take() {
            drop(f);
            let _ = std::fs::remove_file(path);
        }
    }
}

enum PumpOutcome {
    Ok {},
    TooLarge {},
    BadGzip {},
    ClientIo {},
}

fn pump_request_body<R: Read, W: Write>(
    src: &mut R,
    dst: &mut W,
    max_bytes: u64,
    is_gzip: bool,
) -> PumpOutcome {
    let mut buf = [0u8; STREAM_BUF_SIZE];
    let mut total: u64 = 0;
    loop {
        match src.read(&mut buf) {
            Ok(0) => return PumpOutcome::Ok {},
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    return PumpOutcome::TooLarge {};
                }
                if let Err(e) = dst.write_all(&buf[..n]) {
                    if e.kind() == io::ErrorKind::BrokenPipe {
                        return PumpOutcome::Ok {};
                    }
                    return PumpOutcome::Ok {};
                }
            }
            Err(e) => {
                if is_gzip && e.kind() == io::ErrorKind::InvalidInput {
                    return PumpOutcome::BadGzip {};
                }
                if e.kind() == io::ErrorKind::InvalidData {
                    return if is_gzip {
                        PumpOutcome::BadGzip {}
                    } else {
                        PumpOutcome::TooLarge {}
                    };
                }
                return PumpOutcome::ClientIo {};
            }
        }
    }
}

/// Write a plain error response for streaming Smart HTTP rejections.
fn write_stream_error<W: Write>(out: &mut W, status: u16, msg: &str) {
    let mut headers = vec![
        h("Content-Type", "text/plain; charset=utf-8"),
        h("X-Content-Type-Options", "nosniff"),
    ];
    headers.extend(no_cache_headers());
    let _ = write_response(out, status, None, &headers, msg.as_bytes());
    let _ = out.flush();
}

/// Target repository/service parameters for streaming Smart HTTP RPCs.
pub struct RpcStreamTarget<'a> {
    pub git_dir: &'a Path,
    pub service: &'a str,
    pub opts: &'a SmartGitOptions,
    pub read_through_upstream: &'a str,
}

/// Stream a Git Smart HTTP RPC (`git-receive-pack`, `git-upload-pack`,
/// `git-upload-archive`) end-to-end with optional shadow read-through
/// pull-on-miss, without buffering request packfiles or upload-pack responses.
pub fn serve_rpc_stream_read_through<S: Read + Write>(
    reader: &mut BufReader<S>,
    req: &Request,
    framing: BodyFraming,
    expect: ExpectContinue,
    target: RpcStreamTarget<'_>,
) {
    let RpcStreamTarget {
        git_dir,
        service,
        opts,
        read_through_upstream,
    } = target;
    if !req.method.eq_ignore_ascii_case("POST") {
        write_stream_error(reader.get_mut(), 405, "method not allowed\n");
        return;
    }
    if !repo_accessible(git_dir, opts.flags.has(SmartFlags::ENFORCE_EXPORT_OK)) {
        let _ = write_response(reader.get_mut(), 404, None, &no_cache_headers(), &[]);
        return;
    }
    if !service_enabled(
        git_dir,
        service,
        opts.flags.has(SmartFlags::ENFORCE_REC_PACK),
    ) {
        let _ = write_response(reader.get_mut(), 403, None, &no_cache_headers(), &[]);
        return;
    }

    let max_bytes = max_git_body_bytes();
    if let BodyFraming::ContentLength(n) = framing
        && n > max_bytes
    {
        write_stream_error(reader.get_mut(), 413, "request body too large\n");
        return;
    }
    let archive_request = service == "git-upload-archive";
    let archive_limit = crate::gitexec::MAX_ARCHIVE_REQUEST_BYTES as u64;
    if archive_request
        && let BodyFraming::ContentLength(n) = framing
        && n > archive_limit
    {
        write_stream_error(reader.get_mut(), 413, "request body too large\n");
        return;
    }

    if expect == (ExpectContinue::Requested {}) {
        let _ = reader.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        let _ = reader.get_mut().flush();
    }

    let subcmd = service.trim_start_matches("git-");
    let is_gzip = req
        .header("Content-Encoding")
        .is_some_and(|v| v.eq_ignore_ascii_case("gzip"));
    let mut buffered_body: Option<Vec<u8>> = None;
    let mut overflow_prefix: Option<Vec<u8>> = None;
    let mut stream_reader: Option<FramedBodyReader<'_, BufReader<S>>> = None;
    if archive_request {
        let mut raw = Vec::new();
        let (read_res, exceeded) = {
            let mut body_reader = FramedBodyReader::new(reader, framing, archive_limit);
            let res = if is_gzip {
                let mut dec = flate2::read::GzDecoder::new(&mut body_reader);
                let mut limited = dec.by_ref().take(archive_limit + 1);
                limited.read_to_end(&mut raw)
            } else {
                let mut limited = (&mut body_reader).take(archive_limit + 1);
                limited.read_to_end(&mut raw)
            };
            (res, body_reader.exceeded_limit())
        };
        if exceeded || raw.len() as u64 > archive_limit {
            write_stream_error(reader.get_mut(), 413, "request body too large\n");
            return;
        }
        if read_res.is_err() {
            write_stream_error(
                reader.get_mut(),
                400,
                if is_gzip {
                    "invalid gzip body\n"
                } else {
                    "invalid request body\n"
                },
            );
            return;
        }
        if !opts.flags.has(SmartFlags::SHOW_ALL)
            && let Some(reason) =
                crate::gitexec::upload_archive_hidden_ref_in(git_dir, &raw, &opts.hide_ref_prefixes)
        {
            write_stream_error(reader.get_mut(), 403, &format!("{reason}\n"));
            return;
        }
        buffered_body = Some(raw);
    } else if service == "git-upload-pack" && !read_through_upstream.is_empty() {
        let cap = MAX_READ_THROUGH_INSPECT_BYTES;
        let mut body_reader = FramedBodyReader::new(reader, framing, max_bytes);
        let mut raw = Vec::new();
        let read_res = (&mut body_reader)
            .take((cap + 1) as u64)
            .read_to_end(&mut raw);
        if body_reader.exceeded_limit() {
            write_stream_error(reader.get_mut(), 413, "request body too large\n");
            return;
        }
        if read_res.is_err() {
            write_stream_error(reader.get_mut(), 400, "invalid request body\n");
            return;
        }
        if raw.len() <= cap {
            if is_gzip {
                let mut dec = flate2::read::GzDecoder::new(&raw[..]);
                let mut out = Vec::new();
                if dec
                    .by_ref()
                    .take((cap + 1) as u64)
                    .read_to_end(&mut out)
                    .is_err()
                {
                    write_stream_error(reader.get_mut(), 400, "invalid gzip body\n");
                    return;
                }
                if out.len() <= cap {
                    ensure_read_through_objects(git_dir, read_through_upstream, opts, &out);
                    buffered_body = Some(out);
                } else {
                    overflow_prefix = Some(raw);
                    stream_reader = Some(body_reader);
                }
            } else {
                ensure_read_through_objects(git_dir, read_through_upstream, opts, &raw);
                buffered_body = Some(raw);
            }
        } else {
            overflow_prefix = Some(raw);
            stream_reader = Some(body_reader);
        }
    } else {
        stream_reader = Some(FramedBodyReader::new(reader, framing, max_bytes));
    }
    let mut args = build_service_args(subcmd, opts);
    if service != "git-upload-archive" {
        args.push("--stateless-rpc".to_string());
    }
    args.push(git_dir.display().to_string());

    let mut cmd = Command::new("git");
    cmd.args(&args);
    apply_env(&mut cmd, req, opts);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            write_stream_error(reader.get_mut(), 500, &format!("{e}\n"));
            return;
        }
    };

    let mut child_stdin = child.stdin.take();
    let Some(mut child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        write_stream_error(reader.get_mut(), 500, "git stdout unavailable\n");
        return;
    };

    let stdin_done = Arc::new(AtomicBool::new(false));
    let stdin_done_bg = Arc::clone(&stdin_done);
    let stdout_bg = std::thread::spawn(move || {
        let mut spool = OutSpool::new();
        let mut first_live = Vec::new();
        let mut buf = [0u8; STREAM_BUF_SIZE];
        loop {
            match child_stdout.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if stdin_done_bg.load(Ordering::Acquire) {
                        first_live.extend_from_slice(&buf[..n]);
                        break;
                    }
                    if spool.push(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
        (child_stdout, spool, first_live)
    });

    let outcome = if let Some(mut sin) = child_stdin.take() {
        if let Some(data) = buffered_body.as_deref() {
            if sin.write_all(data).is_ok() {
                PumpOutcome::Ok {}
            } else {
                PumpOutcome::ClientIo {}
            }
        } else if let Some(mut body_reader) = stream_reader.take() {
            let res = if let Some(prefix) = overflow_prefix.take() {
                let mut chained = std::io::Cursor::new(prefix).chain(&mut body_reader);
                if is_gzip {
                    let gz_limit = if service == "git-upload-pack" {
                        max_bytes.min(MAX_BUFFERED_GZIP_BYTES)
                    } else {
                        max_bytes
                    };
                    let mut dec = flate2::read::GzDecoder::new(&mut chained);
                    pump_request_body(&mut dec, &mut sin, gz_limit, true)
                } else {
                    pump_request_body(&mut chained, &mut sin, max_bytes, false)
                }
            } else if is_gzip {
                let mut dec = flate2::read::GzDecoder::new(&mut body_reader);
                pump_request_body(&mut dec, &mut sin, max_bytes, true)
            } else {
                pump_request_body(&mut body_reader, &mut sin, max_bytes, false)
            };
            if body_reader.exceeded_limit() {
                PumpOutcome::TooLarge {}
            } else {
                res
            }
        } else {
            PumpOutcome::Ok {}
        }
    } else {
        PumpOutcome::Ok {}
    };
    stdin_done.store(true, Ordering::Release);

    match outcome {
        PumpOutcome::TooLarge {} => {
            let _ = child.kill();
            let _ = stdout_bg.join();
            let _ = child.wait();
            write_stream_error(reader.get_mut(), 413, "request body too large\n");
            return;
        }
        PumpOutcome::BadGzip {} => {
            let _ = child.kill();
            let _ = stdout_bg.join();
            let _ = child.wait();
            write_stream_error(reader.get_mut(), 400, "invalid gzip body\n");
            return;
        }
        PumpOutcome::ClientIo {} => {
            let _ = child.kill();
            let _ = stdout_bg.join();
            let _ = child.wait();
            return;
        }
        PumpOutcome::Ok {} => {}
    }

    let Ok((mut child_stdout, mut spool, first_live)) = stdout_bg.join() else {
        let _ = child.kill();
        let _ = child.wait();
        write_stream_error(reader.get_mut(), 500, "git stdout reader panicked\n");
        return;
    };

    let content_type = format!("application/x-{service}-result");
    let out = reader.get_mut();
    let head = format!(
        "HTTP/1.1 200 OK\r\n\
         Expires: Fri, 01 Jan 1980 00:00:00 GMT\r\n\
         Pragma: no-cache\r\n\
         Cache-Control: no-cache, max-age=0, must-revalidate\r\n\
         Content-Type: {content_type}\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: close\r\n\r\n"
    );
    let mut write_ok = out.write_all(head.as_bytes()).is_ok();
    if write_ok {
        write_ok = spool.write_chunks(out).is_ok();
    }
    if write_ok && !first_live.is_empty() {
        write_ok = write_chunk(out, &first_live).is_ok();
    }
    let mut buf = [0u8; STREAM_BUF_SIZE];
    while write_ok {
        match child_stdout.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if write_chunk(out, &buf[..n]).is_err() {
                    write_ok = false;
                }
            }
            Err(_) => {
                write_ok = false;
            }
        }
    }
    if write_ok {
        let _ = finish_chunked(out);
    } else {
        let _ = child.kill();
    }
    let _ = child.wait();
}

fn expand_namespace_prefix(ns: &str) -> String {
    let mut b = String::new();
    for part in ns.trim_matches('/').split('/') {
        if !part.is_empty() {
            b.push_str("refs/namespaces/");
            b.push_str(part);
            b.push('/');
        }
    }
    b
}

/// Dynamic dumb `info/refs` via `git for-each-ref`.
pub fn serve_dumb_info_refs(_req: &Request, git_dir: &Path, opts: &SmartGitOptions) -> Reply {
    if !get_any_file_enabled(git_dir) {
        return Reply::buf(403, no_cache_headers(), Vec::new());
    }
    let mut prefix = "refs/".to_string();
    let mut strip = String::new();
    if !opts.namespace.is_empty() {
        let ns = expand_namespace_prefix(&opts.namespace);
        prefix = format!("{ns}refs/");
        strip = ns;
    }
    let format = "%(objectname)\t%(refname)\n%(*objectname)\t%(refname)^{}";
    let out = run_git(
        &[
            "--git-dir".to_string(),
            git_dir.display().to_string(),
            "for-each-ref".to_string(),
            "--format=".to_string() + format,
            prefix,
        ],
        None,
    );
    if !out.status_ok {
        return Reply::buf(404, no_cache_headers(), Vec::new());
    }
    let raw = String::from_utf8_lossy(&out.stdout);
    let mut buf = String::new();
    for line in raw.split('\n') {
        if line.is_empty() || line.starts_with('\t') {
            continue;
        }
        let line = if !strip.is_empty() {
            if let Some((oid, refname)) = line.split_once('\t') {
                format!("{oid}\t{}", refname.trim_start_matches(&strip))
            } else {
                line.to_string()
            }
        } else {
            line.to_string()
        };
        buf.push_str(&line);
        buf.push('\n');
    }
    let mut headers = no_cache_headers();
    headers.push(h("Content-Type", "text/plain; charset=utf-8"));
    Reply::buf(200, headers, buf.into_bytes())
}

/// Dumb `HEAD` (with optional namespace rewriting).
pub fn serve_dumb_head(req: &Request, git_dir: &Path, opts: &SmartGitOptions) -> Reply {
    if !repo_accessible(git_dir, opts.flags.has(SmartFlags::ENFORCE_EXPORT_OK)) {
        return Reply::buf(404, no_cache_headers(), Vec::new());
    }
    if !get_any_file_enabled(git_dir) {
        return Reply::buf(403, no_cache_headers(), Vec::new());
    }
    if !opts.namespace.is_empty() {
        let ns = expand_namespace_prefix(&opts.namespace);
        let head_ref = format!("{ns}HEAD");
        let sym = run_git(
            &[
                "--git-dir".to_string(),
                git_dir.display().to_string(),
                "symbolic-ref".to_string(),
                head_ref.clone(),
            ],
            None,
        );
        if sym.status_ok {
            let target = String::from_utf8_lossy(&sym.stdout)
                .trim()
                .trim_start_matches(&ns)
                .to_string();
            let mut headers = no_cache_headers();
            headers.push(h("Content-Type", "text/plain"));
            return Reply::buf(200, headers, format!("ref: {target}\n").into_bytes());
        }
        let oid = run_git(
            &[
                "--git-dir".to_string(),
                git_dir.display().to_string(),
                "rev-parse".to_string(),
                "--verify".to_string(),
                head_ref,
            ],
            None,
        );
        if oid.status_ok {
            let mut headers = no_cache_headers();
            headers.push(h("Content-Type", "text/plain"));
            return Reply::buf(200, headers, oid.stdout);
        }
    }
    serve_dumb_file(req, &git_dir.join("HEAD"), "text/plain", false)
}

/// Serve a raw git object/file with explicit content type and ServeContent
/// semantics (Last-Modified, ranges, conditional GET).
pub fn serve_dumb_file(
    req: &Request,
    file_path: &Path,
    content_type: &str,
    cache_forever: bool,
) -> Reply {
    let file = match std::fs::File::open(file_path) {
        Ok(f) => f,
        Err(_) => return Reply::buf(404, no_cache_headers(), Vec::new()),
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(_) => return Reply::buf(404, no_cache_headers(), Vec::new()),
    };
    if meta.is_dir() {
        return Reply::buf(404, no_cache_headers(), Vec::new());
    }
    let len = meta.len();
    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);

    let mut headers: Vec<(String, String)> = Vec::new();
    if cache_forever {
        headers.push(h("Cache-Control", "public, max-age=31536000"));
    } else {
        headers.extend(no_cache_headers());
    }
    headers.push(h("Content-Type", content_type));
    headers.push(h("Last-Modified", http_date(mtime)));
    headers.push(h("Accept-Ranges", "bytes"));

    // Conditional GET.
    if let Some(ims) = req.header("If-Modified-Since")
        && let Some(ims_time) = parse_http_date(ims)
        && mtime
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
            <= ims_time
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
    {
        headers.push(h("Content-Length", "0"));
        return Reply::buf(304, headers, Vec::new());
    }

    let mut data = Vec::new();
    if std::io::Read::read_to_end(&mut std::io::BufReader::new(file), &mut data).is_err() {
        return Reply::buf(404, no_cache_headers(), Vec::new());
    }

    // Range support.
    if let Some(range) = req.header("Range")
        && let Some((start, end)) = parse_range(range, len)
    {
        let slice = data[start as usize..=end as usize].to_vec();
        headers.push(h("Content-Range", format!("bytes {start}-{end}/{len}")));
        headers.push(h("Content-Length", slice.len().to_string()));
        let is_head = req.method.eq_ignore_ascii_case("HEAD");
        let body = if is_head { Vec::new() } else { slice };
        return Reply::buf(206, headers, body);
    }

    headers.push(h("Content-Length", len.to_string()));
    let is_head = req.method.eq_ignore_ascii_case("HEAD");
    let body = if is_head { Vec::new() } else { data };
    Reply::buf(200, headers, body)
}

pub(crate) fn parse_http_date(s: &str) -> Option<SystemTime> {
    // Very small RFC1123 parser sufficient for If-Modified-Since.
    // e.g. "Fri, 18 Dec 2026 09:42:26 GMT"
    let months = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let s = s.trim();
    let parts: Vec<&str> = s.split([',', ' ']).filter(|p| !p.is_empty()).collect();
    // Expected: Day, DD Mon YYYY HH:MM:SS GMT
    if parts.len() < 6 {
        return None;
    }
    let day: u64 = parts[1].parse().ok()?;
    if !(1..=31).contains(&day) {
        return None;
    }
    let mon = months.iter().position(|m| *m == parts[2])? as u64 + 1;
    let year: u64 = parts[3].parse().ok()?;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let hmsp: Vec<&str> = parts[4].split(':').collect();
    if hmsp.len() != 3 {
        return None;
    }
    let hh: u64 = hmsp[0].parse().ok()?;
    let mm: u64 = hmsp[1].parse().ok()?;
    let ss: u64 = hmsp[2].parse().ok()?;
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    // days since epoch via simple leap-year count (bounded by 1970..=9999).
    let mut days: u64 = 0;
    for y in 1970..year {
        days += if is_leap(y) { 366 } else { 365 };
    }
    let mdays = [31u64, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for m in 1..mon {
        days += mdays[(m - 1) as usize];
        if m == 2 && is_leap(year) {
            days += 1;
        }
    }
    days += day - 1;
    Some(UNIX_EPOCH + std::time::Duration::from_secs(days * 86400 + hh * 3600 + mm * 60 + ss))
}

fn is_leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

pub(crate) fn parse_range(header: &str, len: u64) -> Option<(u64, u64)> {
    let h = header.trim();
    let spec = h.strip_prefix("bytes=")?;
    let (a, b) = spec.split_once('-')?;
    // An empty resource has no satisfiable byte range; guard before any
    // `len - 1` arithmetic so `bytes=0-` never underflows in debug builds.
    if len == 0 {
        return None;
    }
    if a.is_empty() {
        // suffix range -N
        let n: u64 = b.parse().ok()?;
        if n == 0 || len == 0 {
            return None;
        }
        let start = len.saturating_sub(n);
        return Some((start, len - 1));
    }
    let start: u64 = a.parse().ok()?;
    let end = if b.is_empty() {
        len - 1
    } else {
        b.parse().ok()?
    };
    if start >= len || end < start {
        return None;
    }
    Some((start, std::cmp::min(end, len - 1)))
}

/// Resolve a repo-relative path to a git directory, matching resolveGitDir.
/// Returns `None` when the path escapes `www_dir` or contains traversal.
pub fn resolve_git_dir(www_dir: &Path, repo_rel: &str) -> Option<PathBuf> {
    let trimmed = repo_rel.trim_matches('/');
    if trimmed.is_empty() || !crate::httpmod::is_safe_rel_path(trimmed) {
        return None;
    }
    let root_canon = std::fs::canonicalize(www_dir).ok()?;
    let cand = crate::httpmod::resolve_under_dir(www_dir, trimmed)?;
    let cand_git = PathBuf::from(format!("{}.git", cand.display()));
    let cand_dotgit = cand.join(".git");
    for candidate in [&cand, &cand_git, &cand_dotgit] {
        if candidate.join("HEAD").exists() {
            let canon = std::fs::canonicalize(candidate).ok()?;
            if canon.starts_with(&root_canon) {
                return Some(candidate.clone());
            }
        }
    }
    Some(cand)
}

#[cfg(test)]
mod tests {
    use super::{parse_http_date, parse_range};
    use std::io::Write as _;

    #[test]
    fn parse_range_empty_file_returns_none_without_underflow() {
        assert_eq!(parse_range("bytes=0-", 0), None);
        assert_eq!(parse_range("bytes=0-0", 0), None);
        assert_eq!(parse_range("bytes=-5", 0), None);
        assert_eq!(parse_range("bytes=0-", 10), Some((0, 9)));
        assert_eq!(parse_range("bytes=-4", 10), Some((6, 9)));
        assert_eq!(parse_range("bytes=5-100", 10), Some((5, 9)));
        assert_eq!(parse_range("bytes=10-", 10), None);
    }

    #[test]
    fn parse_http_date_rejects_panics_and_huge_years() {
        assert!(parse_http_date("Fri, 18 Dec 2026 09:42:26 GMT").is_some());
        assert!(parse_http_date("Fri, 18 Dec 2026 09:42 GMT").is_none());
        assert!(parse_http_date("Fri, 18 Dec 2026 09:42:26:99 GMT").is_none());
        assert!(parse_http_date("Fri, 0 Dec 2026 09:42:26 GMT").is_none());
        assert!(parse_http_date("Fri, 18 Dec 999999999999 09:42:26 GMT").is_none());
        assert!(parse_http_date("Fri, 18 Dec 1969 09:42:26 GMT").is_none());
        assert!(parse_http_date("Fri, 18 Dec 10000 09:42:26 GMT").is_none());
    }

    #[test]
    fn upload_archive_rejects_hidden_refs_in_default_view_only() {
        use super::{SmartFlags, SmartGitOptions};
        use crate::httpmod::Request;

        fn pkt_args(args: &[&str]) -> Vec<u8> {
            let mut out = Vec::new();
            for a in args {
                let line = format!("argument {a}\n");
                out.extend_from_slice(format!("{:04x}{line}", line.len() + 4).as_bytes());
            }
            out.extend_from_slice(b"0000");
            out
        }
        fn archive_req(body: Vec<u8>) -> Request {
            Request {
                method: "POST".to_string(),
                target: "/repo/git-upload-archive".to_string(),
                raw_path: "/repo/git-upload-archive".to_string(),
                path: "/repo/git-upload-archive".to_string(),
                raw_query: String::new(),
                proto: "HTTP/1.1".to_string(),
                headers: Vec::new(),
                body,
                remote: "127.0.0.1:1".to_string(),
                body_budget: None,
            }
        }
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "graft-archive-hide-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let repo = dir.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let git = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .current_dir(&repo)
                .args(args)
                .output()
                .expect("run git");
            assert!(
                out.status.success(),
                "git {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        git(&["init", "-q"]);
        git(&["config", "user.email", "t@example.com"]);
        git(&["config", "user.name", "t"]);
        std::fs::write(repo.join("f.txt"), b"hello\n").unwrap();
        git(&["add", "f.txt"]);
        git(&["commit", "-q", "-m", "init"]);
        git(&["update-ref", "refs/heads/artifacts/secret", "HEAD"]);
        let git_dir = repo.join(".git");

        let mut opts = SmartGitOptions {
            hide_ref_prefixes: vec!["refs/heads/artifacts/".to_string()],
            ..Default::default()
        };
        let hidden_req = archive_req(pkt_args(&["--format=tar", "artifacts/secret"]));
        let denied = super::serve_rpc(&hidden_req, &git_dir, "git-upload-archive", &opts);
        assert_eq!(
            denied.log_status, 403,
            "default-view archive of hidden ref must be rejected"
        );
        // Abbreviated/unknown options fail closed and cannot hide the treeish.
        for args in [
            vec!["--form", "tar", "artifacts/secret"],
            vec!["--pref", "x/", "artifacts/secret"],
            vec!["--mti", "now", "artifacts/secret"],
        ] {
            let req = archive_req(pkt_args(&args));
            let resp = super::serve_rpc(&req, &git_dir, "git-upload-archive", &opts);
            assert_eq!(resp.log_status, 403, "args={args:?}");
        }
        // Implicit refs/graft/ hiding applies even with no configured prefixes.
        git(&["update-ref", "refs/graft/train/main/1", "HEAD"]);
        let graft_req = archive_req(pkt_args(&["--format=tar", "refs/graft/train/main/1"]));
        let no_hide_opts = SmartGitOptions {
            hide_ref_prefixes: Vec::new(),
            ..Default::default()
        };
        let graft_resp =
            super::serve_rpc(&graft_req, &git_dir, "git-upload-archive", &no_hide_opts);
        assert_eq!(
            graft_resp.log_status, 403,
            "refs/graft/ must always be hidden from archive"
        );
        // HEAD symref pointing at a hidden ref is rejected.
        let head_file = git_dir.join("HEAD");
        let original_head = std::fs::read_to_string(&head_file).unwrap();
        std::fs::write(&head_file, "ref: refs/heads/artifacts/secret\n").unwrap();
        let head_req = archive_req(pkt_args(&["--format=tar", "HEAD"]));
        let head_resp = super::serve_rpc(&head_req, &git_dir, "git-upload-archive", &opts);
        assert_eq!(
            head_resp.log_status, 403,
            "hidden HEAD symref must be rejected"
        );
        std::fs::write(&head_file, original_head).unwrap();

        let main_req = archive_req(pkt_args(&["--format=tar", "main"]));
        let main_ok = super::serve_rpc(&main_req, &git_dir, "git-upload-archive", &opts);
        assert_eq!(
            main_ok.log_status, 200,
            "default-view archive of a visible ref must succeed"
        );

        // 1 MiB request-body cap applies to raw and decompressed gzip bodies.
        let oversized = vec![b'A'; 1024 * 1024 + 1024];
        let mut raw_req = archive_req(oversized.clone());
        raw_req.headers = vec![("Content-Encoding".to_string(), "gzip".to_string())];
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&oversized).unwrap();
        raw_req.body = enc.finish().unwrap();
        let resp = super::serve_rpc(&raw_req, &git_dir, "git-upload-archive", &opts);
        assert_eq!(resp.log_status, 413, "gzip bomb must be 413");
        let plain_big = archive_req(oversized);
        let resp = super::serve_rpc(&plain_big, &git_dir, "git-upload-archive", &opts);
        assert_eq!(
            resp.log_status, 413,
            "oversized raw archive body must be 413"
        );

        opts.flags = opts.flags.with(SmartFlags::SHOW_ALL);
        let allowed = super::serve_rpc(&hidden_req, &git_dir, "git-upload-archive", &opts);
        assert_eq!(
            allowed.log_status, 200,
            "/all/ view must allow archiving hidden refs"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn upload_archive_streaming_caps_compressed_and_decompressed_body() {
        use super::{RpcStreamTarget, SmartGitOptions, serve_rpc_stream_read_through};
        use crate::httpmod::Request;
        use graft_core::http_body::{BodyFraming, ExpectContinue};
        use std::io::Write;

        struct Duplex {
            input: std::io::Cursor<Vec<u8>>,
            output: Vec<u8>,
        }
        impl std::io::Read for Duplex {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                self.input.read(buf)
            }
        }
        impl std::io::Write for Duplex {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.output.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "graft-archive-stream-cap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        let opts = SmartGitOptions::default();
        let service = "git-upload-archive";

        // Oversized declared Content-Length is rejected before reading/spawn.
        let req = Request {
            method: "POST".to_string(),
            target: "/repo/git-upload-archive".to_string(),
            raw_path: "/repo/git-upload-archive".to_string(),
            path: "/repo/git-upload-archive".to_string(),
            raw_query: String::new(),
            proto: "HTTP/1.1".to_string(),
            headers: Vec::new(),
            body: Vec::new(),
            remote: "127.0.0.1:1".to_string(),
            body_budget: None,
        };
        let mut duplex = Duplex {
            input: std::io::Cursor::new(Vec::new()),
            output: Vec::new(),
        };
        {
            let mut reader = std::io::BufReader::new(&mut duplex);
            serve_rpc_stream_read_through(
                &mut reader,
                &req,
                BodyFraming::ContentLength((1024 * 1024 + 1) as u64),
                ExpectContinue::None {},
                RpcStreamTarget {
                    git_dir: &dir,
                    service,
                    opts: &opts,
                    read_through_upstream: "",
                },
            );
        }
        let text = String::from_utf8_lossy(&duplex.output);
        assert!(text.starts_with("HTTP/1.1 413"), "got: {text}");

        // Small compressed gzip expanding past 1 MiB is rejected with 413.
        let oversized = vec![b'B'; 1024 * 1024 + 4096];
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        enc.write_all(&oversized).unwrap();
        let gz = enc.finish().unwrap();
        let gz_req = Request {
            method: "POST".to_string(),
            target: "/repo/git-upload-archive".to_string(),
            raw_path: "/repo/git-upload-archive".to_string(),
            path: "/repo/git-upload-archive".to_string(),
            raw_query: String::new(),
            proto: "HTTP/1.1".to_string(),
            headers: vec![("Content-Encoding".to_string(), "gzip".to_string())],
            body: Vec::new(),
            remote: "127.0.0.1:1".to_string(),
            body_budget: None,
        };
        let framing = BodyFraming::ContentLength(gz.len() as u64);
        let mut duplex = Duplex {
            input: std::io::Cursor::new(gz),
            output: Vec::new(),
        };
        {
            let mut reader = std::io::BufReader::new(&mut duplex);
            serve_rpc_stream_read_through(
                &mut reader,
                &gz_req,
                framing,
                ExpectContinue::None {},
                RpcStreamTarget {
                    git_dir: &dir,
                    service,
                    opts: &opts,
                    read_through_upstream: "",
                },
            );
        }
        let text = String::from_utf8_lossy(&duplex.output);
        assert!(text.starts_with("HTTP/1.1 413"), "gzip bomb got: {text}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_config_cache_hits_and_invalidates_on_stat_change() {
        use super::{
            CFG_RECEIVE_PACK, get_any_file_enabled, has_git_config_env_overrides,
            http_config_cache, service_enabled,
        };
        assert!(
            super::GIT_CONFIG_OVERRIDE_VARS
                .iter()
                .all(|key| has_git_config_env_overrides(|k| k == *key))
        );
        assert!(!has_git_config_env_overrides(|_| false));

        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("graft-smart-cfg-{}-{ns}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let git = |a: &[&str]| {
            assert!(
                std::process::Command::new("git")
                    .current_dir(&dir)
                    .args(a)
                    .status()
                    .unwrap()
                    .success()
            )
        };
        git(&["init", "--bare", "-q"]);
        assert!(!service_enabled(&dir, "git-receive-pack", true));
        assert!(service_enabled(&dir, "git-upload-pack", true));
        assert!(get_any_file_enabled(&dir));

        // Sentinel override proves the next call returns from cache without spawning git.
        http_config_cache()
            .write()
            .unwrap()
            .get_mut(&dir)
            .expect("cache populated")
            .1[CFG_RECEIVE_PACK] = Some(Some(true));
        assert!(service_enabled(&dir, "git-receive-pack", true));

        // `git config` atomically replaces $GIT_DIR/config, changing stat stamp immediately.
        git(&["config", "http.receivepack", "false"]);
        git(&["config", "http.uploadpack", "false"]);
        git(&["config", "http.uploadarchive", "true"]);
        git(&["config", "http.getanyfile", "false"]);
        assert!(!service_enabled(&dir, "git-receive-pack", true));
        assert!(!service_enabled(&dir, "git-upload-pack", true));
        assert!(service_enabled(&dir, "git-upload-archive", true));
        assert!(!get_any_file_enabled(&dir));

        // Editing an `[include]` target invalidates cache even when `$GIT_DIR/config` is untouched.
        let inc_path = dir.join("included.conf");
        std::fs::write(&inc_path, "[http]\n\treceivepack = true\n").unwrap();
        git(&["config", "include.path", inc_path.to_str().unwrap()]);
        assert!(service_enabled(&dir, "git-receive-pack", true));
        std::fs::write(&inc_path, "[http]\n\treceivepack = false\n").unwrap();
        assert!(!service_enabled(&dir, "git-receive-pack", true));

        // Missing config file falls back cleanly to uncached git config --bool.
        std::fs::remove_file(dir.join("config")).unwrap();
        assert!(get_any_file_enabled(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_upload_pack_wants_and_ref_filter() {
        use super::{is_safe_read_through_ref, parse_upload_pack_wants};
        let pkt = |s: &str| format!("{:04x}{s}", s.len() + 4);
        let oid_a = "a".repeat(40);
        let oid_b = "b".repeat(40);

        // Protocol v2 fetch: want + want-ref + dedup.
        let v2_fetch = format!(
            "{}0001{}{}{}0000",
            pkt("command=fetch\n"),
            pkt(&format!("want {oid_a}\n")),
            pkt(&format!("want {oid_a}\n")),
            pkt("want-ref refs/pull/42/merge\n"),
        );
        let (oids, refs) = parse_upload_pack_wants(v2_fetch.as_bytes());
        assert_eq!(oids, vec![oid_a.clone()]);
        assert_eq!(refs, vec!["refs/pull/42/merge"]);

        // Protocol v2 ls-refs: ref-prefix skips trailing slash prefixes.
        let v2_ls = format!(
            "{}0001{}{}{}0000",
            pkt("command=ls-refs\n"),
            pkt("ref-prefix refs/heads/\n"),
            pkt("ref-prefix refs/pull/99/merge\n"),
            pkt("ref-prefix refs/heads/refs/pull/99/merge\n"),
        );
        let (oids2, refs2) = parse_upload_pack_wants(v2_ls.as_bytes());
        assert!(oids2.is_empty());
        assert_eq!(
            refs2,
            vec!["refs/pull/99/merge", "refs/heads/refs/pull/99/merge"]
        );

        // Protocol v0/v1 want with capabilities.
        let v1 = format!("{}0000", pkt(&format!("want {oid_b} multi_ack_detailed\n")));
        let (oids3, refs3) = parse_upload_pack_wants(v1.as_bytes());
        assert_eq!(oids3, vec![oid_b]);
        assert!(refs3.is_empty());

        // Ref safety filter.
        let hidden = vec!["refs/heads/artifacts/".to_string()];
        assert!(is_safe_read_through_ref(
            "refs/pull/42/merge",
            &hidden,
            false
        ));
        assert!(is_safe_read_through_ref(
            "refs/pull/42/head",
            &hidden,
            false
        ));
        assert!(is_safe_read_through_ref("refs/heads/main", &hidden, false));
        assert!(is_safe_read_through_ref("refs/tags/v1.0.0", &hidden, false));
        assert!(!is_safe_read_through_ref(
            "refs/heads/artifacts/a",
            &hidden,
            false
        ));
        assert!(is_safe_read_through_ref(
            "refs/heads/artifacts/a",
            &hidden,
            true
        ));
        assert!(!is_safe_read_through_ref(
            "refs/heads/refs/pull/42/merge",
            &hidden,
            false
        ));
        assert!(!is_safe_read_through_ref(
            "refs/graft/ondemand/abc",
            &hidden,
            true
        ));
        assert!(!is_safe_read_through_ref(
            "refs/pull/42/other",
            &hidden,
            false
        ));
        assert!(!is_safe_read_through_ref(
            "--upload-pack=evil",
            &hidden,
            true
        ));
        assert!(!is_safe_read_through_ref("refs/heads/a..b", &hidden, true));
        assert!(!is_safe_read_through_ref("refs/heads/*", &hidden, true));

        // Bounded negative cache records and expires absent keys cleanly.
        let p = std::path::Path::new("/data00/tmp/graft-neg-cache-unit");
        let now = std::time::Instant::now();
        assert!(!super::is_neg_cached(p, "refs/pull/999999/merge", now));
        super::record_neg_cache(p, &["refs/pull/999999/merge".to_string()], now);
        assert!(super::is_neg_cached(p, "refs/pull/999999/merge", now));
        assert!(!super::is_neg_cached(
            p,
            "refs/pull/999999/merge",
            now + super::READ_THROUGH_NEG_CACHE_TTL + std::time::Duration::from_secs(1)
        ));
    }
}
