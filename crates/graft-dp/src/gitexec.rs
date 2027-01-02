//! Rust port of `internal/gitexec/gitexec.go`.
//!
//! Every Git operation is a real `git` subprocess with a fixed `--git-dir`,
//! a non-interactive environment (`GIT_TERMINAL_PROMPT=0`, `LC_ALL=C`) and
//! caller-supplied `KEY=VALUE` environment entries. No Git library is linked;
//! the reference implementation itself shells out.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use graft_core::mechanical::{MechanicalStrategy, PathResolution, union_sorted_lines};
use graft_core::model::{CustomScanRule, uses_upstream_shorthand};
use graft_core::pattern::path_excluded;
use graft_core::policy::{
    CompiledCustomRule, UnifiedDiffScanner, ai_trailer_present, compile_custom_rules,
    secret_rule_id,
};
use graft_core::process::{MAX_TIMEOUT_SECS, parse_timeout_secs, run_command_with_timeout};
use graft_core::text::hex_encode;
use graft_core::wire::{
    BlobPayload, CommitMeta, CommitSummary, ListCommitsRequest, ListCommitsResponse,
    ListTreeRequest, ListTreeResponse, MergeTreeJob, MergeTreeResult, PatchDiffRequest,
    PatchDiffResponse, ReadBlobPreviewRequest, ReadBlobPreviewResponse, Ref, TreeEntry,
    TreeEntryKind, UpstreamPushPolicy,
};
use sha2::{Digest, Sha256};

/// The all-zero object id used as the "no parent / empty tree boundary".
pub const ZERO_OID: &str = "0000000000000000000000000000000000000000";

/// Git's canonical empty tree OID, used as the diff base for root/initial
/// pushes so merge commits cannot emit an empty diff.
pub const EMPTY_TREE_OID: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// Structured result of the streaming quarantine scanner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineFinding {
    pub allowed: bool,
    pub code: String,
    pub rule_id: String,
    pub summary: String,
    pub paths: Vec<String>,
}

/// Added/modified/deleted/all path summary from a name-status diff.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiffStat {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub all: Vec<String>,
}

/// Captured git invocation result. A nonzero exit is represented by `code`;
/// only a failure to spawn git yields `Err` from the runner.
#[derive(Debug, Clone)]
pub struct GitOutput {
    pub code: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

impl GitOutput {
    #[must_use]
    pub fn stdout_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    #[must_use]
    pub fn stderr_lossy(&self) -> String {
        String::from_utf8_lossy(&self.stderr).trim().to_string()
    }
}

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn apply_env(cmd: &mut Command, extra_env: &[String]) {
    cmd.env("GIT_TERMINAL_PROMPT", "0");
    cmd.env("LC_ALL", "C");
    for kv in extra_env {
        if let Some((k, v)) = kv.split_once('=') {
            cmd.env(k, v);
        } else {
            cmd.env(kv, "");
        }
    }
}

/// Run git with an optional fixed `--git-dir`.
pub fn run(git_dir: &str, extra_env: &[String], args: &[String]) -> Result<GitOutput, String> {
    run_with_stdin(git_dir, extra_env, args, None)
}

/// Default wall-clock limit for a single git invocation.
const DEFAULT_GIT_TIMEOUT_SECS: u64 = 180;

fn git_timeout() -> Duration {
    let raw = std::env::var("GRAFT_GIT_TIMEOUT_SECS").ok();
    Duration::from_secs(parse_timeout_secs(
        raw.as_deref(),
        DEFAULT_GIT_TIMEOUT_SECS,
        MAX_TIMEOUT_SECS,
    ))
}

/// Inherited environment variables that can override TLS/auth/transport
/// behavior of a network Git subprocess; removed in the isolation path.
const ISOLATED_GIT_ENV_DENYLIST: &[&str] = &[
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "GIT_SSL_NO_VERIFY",
    "GIT_SSL_CAINFO",
    "GIT_SSL_CAPATH",
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_CONFIG",
    "GIT_DIR",
    "GIT_COMMON_DIR",
    "GIT_WORK_TREE",
    "GIT_EXTERNAL_DIFF",
    "GIT_NO_REPLACE_OBJECTS",
    "GIT_REPLACE_REF_BASE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_ATTR_SOURCE",
];

/// Private empty working directory (0700) used as cwd for standalone network
/// Git invocations (`git_dir` empty) so an enclosing repository's local config
/// (e.g. a CI checkout `.git/config`) is never discovered or scanned.
struct IsolatedWorkDir(PathBuf);

impl IsolatedWorkDir {
    fn create() -> Result<Self, String> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "graft-git-iso-{}-{seq}-{nanos}",
            std::process::id()
        ));
        fs::create_dir(&dir).map_err(|e| format!("create isolated git dir: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| format!("chmod isolated git dir: {e}"))?;
        }
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for IsolatedWorkDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn proxy_upstream_opt_in() -> bool {
    std::env::var("GRAFT_ALLOW_PROXY_UPSTREAM").as_deref() == Ok("1")
}

fn is_forbidden_local_config_key(key: &str, allow_proxy: bool) -> bool {
    if key.starts_with("url.") || key.starts_with("credential.") {
        return true;
    }
    if matches!(key, "core.askpass" | "core.sshcommand" | "core.fsmonitor") {
        return true;
    }
    if key == "core.gitproxy" {
        return !allow_proxy;
    }
    if !key.starts_with("http.") && !key.starts_with("https.") {
        return false;
    }
    if [
        ".sslverify",
        ".sslcainfo",
        ".sslcapath",
        ".sslbackend",
        ".extraheader",
    ]
    .iter()
    .any(|suffix| key.ends_with(suffix))
    {
        return true;
    }
    key.ends_with(".proxy") && !allow_proxy
}

/// Force a clean Git config/credential/TLS environment on `cmd`, preserving
/// keys explicitly supplied by the caller through `extra_env`.
fn apply_isolated_git_env(cmd: &mut Command, extra_env: &[String]) {
    let explicit: Vec<String> = extra_env
        .iter()
        .filter_map(|kv| kv.split_once('=').map(|(k, _)| k.to_ascii_uppercase()))
        .collect();
    let keep = |key: &str| explicit.iter().any(|k| k.eq_ignore_ascii_case(key));
    for (key, _) in std::env::vars_os() {
        let key_str = key.to_string_lossy();
        if key_str.to_ascii_uppercase().starts_with("GIT_CONFIG") && !keep(&key_str) {
            cmd.env_remove(&key);
        }
    }
    for key in ISOLATED_GIT_ENV_DENYLIST {
        if !keep(key) {
            cmd.env_remove(key);
        }
    }
    for (key, value) in [
        ("GIT_CONFIG_GLOBAL", "/dev/null"),
        ("GIT_CONFIG_NOSYSTEM", "1"),
        ("GIT_CONFIG_SYSTEM", "/dev/null"),
        ("GIT_CONFIG_PARAMETERS", ""),
        ("GIT_CONFIG_COUNT", "0"),
        ("GIT_ATTR_NOSYSTEM", "1"),
        ("HOME", "/nonexistent"),
        ("XDG_CONFIG_HOME", "/nonexistent"),
    ] {
        if !keep(key) {
            cmd.env(key, value);
        }
    }
}

fn is_local_odb_read(git_dir: &str, extra_env: &[String], args: &[String]) -> bool {
    if git_dir.is_empty() || !extra_env.is_empty() {
        return false;
    }
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "-c" {
            i += 2;
            continue;
        }
        return matches!(
            arg.as_str(),
            "rev-parse" | "rev-list" | "show" | "diff" | "diff-tree"
        ) || matches!(
            arg.as_str(),
            "merge-base" | "ls-tree" | "log" | "cat-file" | "for-each-ref" | "merge-tree"
        );
    }
    false
}

fn local_config_git(git_dir: &str) -> Command {
    let mut cmd = Command::new("git");
    if !git_dir.is_empty() {
        // Trailing slash mirrors normal repo discovery so `includeIf
        // "gitdir:<repo>/"` patterns match under `--git-dir`.
        let dir = git_dir.trim_end_matches('/');
        cmd.arg("--git-dir").arg(format!("{dir}/"));
    }
    apply_isolated_git_env(&mut cmd, &[]);
    cmd.env("GIT_TERMINAL_PROMPT", "0").env("LC_ALL", "C");
    cmd
}

fn local_config_values(git_dir: &str, key: &str) -> Result<Vec<String>, String> {
    let out = local_config_git(git_dir)
        .args(["config", "--includes", "--get-all", key])
        .output()
        .map_err(|e| format!("inspect local git config: {e}"))?;
    if !out.status.success() {
        // `--get-all` exits 1 when the key is absent.
        if out.status.code() == Some(1) {
            return Ok(Vec::new());
        }
        return Err(format!(
            "local git config key {key} could not be inspected (exit {}): {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8(out.stdout)
        .map_err(|_| "local git config output was not valid UTF-8".to_string())?;
    Ok(stdout.lines().map(str::to_string).collect())
}

/// Inspect the repository-local Git config in its real repository context
/// (`--git-dir`, so `includeIf "gitdir:..."` and `config.worktree` apply) and
/// reject keys that can rewrite URLs, inject proxy/TLS/auth behavior, or run
/// credential/hook helpers during a network operation. `core.hooksPath` is
/// allowed only when it matches the `graft.trustedHookspath` marker written by
/// [`init_bare`] alongside the data plane's own receive hooks.
fn check_local_git_config_isolation(git_dir: &str) -> Result<(), String> {
    if git_dir.is_empty() {
        // Standalone network commands have no explicit repo; the child runs in
        // an isolated cwd so an enclosing checkout repo is never discovered.
        return Ok(());
    }
    let allow_proxy = proxy_upstream_opt_in();
    let out = local_config_git(git_dir)
        .args(["config", "--includes", "--list", "--name-only"])
        .output()
        .map_err(|e| format!("inspect local git config: {e}"))?;
    if !out.status.success() {
        // A non-repo invocation has no local config to inspect yet; inside a
        // repository any inspection failure is fatal (fail closed).
        if git_dir.is_empty() || !Path::new(git_dir).is_dir() {
            return Ok(());
        }
        return Err(format!(
            "local git config could not be inspected (exit {}): {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let stdout = String::from_utf8(out.stdout)
        .map_err(|_| "local git config output was not valid UTF-8".to_string())?;
    let mut has_hookspath = false;
    for line in stdout.lines() {
        let key = line.trim().to_ascii_lowercase();
        if key.is_empty() {
            continue;
        }
        if key == "core.hookspath" {
            has_hookspath = true;
            continue;
        }
        if !is_forbidden_local_config_key(&key, allow_proxy) {
            continue;
        }
        if key.starts_with("url.") {
            return Err(format!(
                "local git config contains a forbidden url.* key (insteadOf rewrite): {key}"
            ));
        }
        return Err(format!(
            "local git config contains a forbidden network/auth key: {key}"
        ));
    }
    if has_hookspath {
        let hookspaths = local_config_values(git_dir, "core.hooksPath")?;
        let trusted = local_config_values(git_dir, "graft.trustedHookspath")?;
        let trusted_ok = trusted.len() == 1
            && !trusted[0].is_empty()
            && !hookspaths.is_empty()
            && hookspaths.iter().all(|p| p == &trusted[0]);
        if !trusted_ok {
            return Err(
                "local git config contains a forbidden network/auth key: core.hookspath"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Read only allowlisted network settings (`credential.*.helper`, and when
/// `include_proxy` is true, `http/https` proxy and `sslcainfo` entries) from
/// global git config (resolving `--includes`). This keeps host credential
/// helpers (e.g. `gh auth git-credential`) and opt-in Keep egress proxies
/// working while `GIT_CONFIG_GLOBAL=/dev/null` continues to block global
/// `url.*.insteadOf`, `http.extraHeader`, redirects, and unrelated config.
fn global_trusted_network_config(
    include_cred_helpers: bool,
    include_proxy: bool,
) -> Vec<(String, String)> {
    let pattern = match (include_cred_helpers, include_proxy) {
        (false, false) => return Vec::new(),
        (true, false) => r"^credential(\..+)?\.helper$",
        (false, true) => r"^(https?\.proxy|http\..+\.proxy|http(\..+)?\.sslcainfo)$",
        (true, true) => {
            r"^(credential(\..+)?\.helper|https?\.proxy|http\..+\.proxy|http(\..+)?\.sslcainfo)$"
        }
    };
    let Ok(out) = Command::new("git")
        .args([
            "config",
            "--global",
            "--includes",
            "--null",
            "--get-regexp",
            pattern,
        ])
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut entries = Vec::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(nl) = rec.iter().position(|&b| b == b'\n') else {
            continue;
        };
        let Ok(key) = std::str::from_utf8(&rec[..nl]) else {
            continue;
        };
        let Ok(val) = std::str::from_utf8(&rec[nl + 1..]) else {
            continue;
        };
        if key.chars().any(char::is_control) {
            continue;
        }
        let lower = key.to_ascii_lowercase();
        let allowed_cred = include_cred_helpers
            && lower.starts_with("credential.")
            && lower.ends_with(".helper")
            && !val.chars().any(|c| c == '\0' || c == '\r');
        let allowed_proxy = include_proxy
            && !val.chars().any(char::is_control)
            && (lower == "http.proxy"
                || lower == "https.proxy"
                || (lower.starts_with("http.") && lower.ends_with(".proxy"))
                || lower == "http.sslcainfo"
                || (lower.starts_with("http.") && lower.ends_with(".sslcainfo")));
        if allowed_cred || allowed_proxy {
            entries.push((key.to_string(), val.to_string()));
        }
    }
    entries
}

/// Run git, feeding `stdin` bytes to the child. Enforces a wall-clock timeout
/// (`GRAFT_GIT_TIMEOUT_SECS`, default 180s) while draining all pipes
/// concurrently.
pub fn run_with_stdin(
    git_dir: &str,
    extra_env: &[String],
    args: &[String],
    stdin: Option<&[u8]>,
) -> Result<GitOutput, String> {
    let mut full: Vec<String> = Vec::with_capacity(args.len() + 2);
    if !git_dir.is_empty() {
        full.push("--git-dir".to_string());
        full.push(git_dir.to_string());
    }
    full.extend(args.iter().cloned());

    let mut cmd = Command::new("git");
    cmd.args(&full);
    apply_env(&mut cmd, extra_env);
    let pinned = args.iter().any(|a| {
        a == "http.followRedirects=false"
            || a.starts_with("http.curloptResolve=")
            || a == "http.proxy="
    });
    let token_bearing = extra_env
        .iter()
        .any(|kv| kv.to_ascii_lowercase().contains("http.extraheader"))
        || args.iter().any(|a| {
            a.to_ascii_lowercase()
                .contains("http.extraheader=authorization")
        });
    let mut isolated_workdir: Option<IsolatedWorkDir> = None;
    if !(pinned || token_bearing) && is_local_odb_read(git_dir, extra_env, args) {
        apply_isolated_git_env(&mut cmd, extra_env);
    }
    if pinned || token_bearing {
        check_local_git_config_isolation(git_dir)?;
        apply_isolated_git_env(&mut cmd, extra_env);
        if git_dir.is_empty() {
            let iso = IsolatedWorkDir::create()?;
            let ceiling = iso
                .path()
                .parent()
                .unwrap_or_else(|| Path::new("/"))
                .to_path_buf();
            cmd.current_dir(iso.path());
            // Never let git walk above the empty working directory into an
            // enclosing repository such as a CI checkout.
            cmd.env("GIT_CEILING_DIRECTORIES", ceiling);
            isolated_workdir = Some(iso);
        }
        let allow_proxy = proxy_upstream_opt_in();
        let base_count = extra_env
            .iter()
            .rev()
            .find_map(|kv| kv.strip_prefix("GIT_CONFIG_COUNT="))
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);
        let trusted = global_trusted_network_config(!token_bearing, allow_proxy);
        if trusted.is_empty() && base_count == 0 {
            cmd.env_remove("GIT_CONFIG_COUNT");
        } else if !trusted.is_empty() {
            cmd.env("GIT_CONFIG_COUNT", (base_count + trusted.len()).to_string());
            for (offset, (k, v)) in trusted.into_iter().enumerate() {
                let idx = base_count + offset;
                cmd.env(format!("GIT_CONFIG_KEY_{idx}"), k);
                cmd.env(format!("GIT_CONFIG_VALUE_{idx}"), v);
            }
        }
    }

    let output = run_command_with_timeout(cmd, stdin, git_timeout(), "git")?;
    drop(isolated_workdir);
    let code = output.status.code().unwrap_or(-1);
    Ok(GitOutput {
        code,
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

fn redact_git_text(input: &str) -> String {
    let mut url_redacted = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        url_redacted.push_str(&rest[..scheme_pos + 3]);
        let after_scheme = &rest[scheme_pos + 3..];
        // The authority/userinfo ends at whitespace or the start of the path,
        // query, or fragment. Quotes are deliberately NOT authority delimiters:
        // credentials may contain `"`/`'` (e.g. `https://ali"ce:tok@host/repo`)
        // and must stay redacted through the terminating `@`.
        let authority_end = after_scheme
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '/' | '?' | '#'))
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        let after_authority = if let Some(at_pos) = authority.rfind('@') {
            url_redacted.push_str("[redacted]@");
            &after_scheme[at_pos + 1..]
        } else {
            url_redacted.push_str(authority);
            &after_scheme[authority_end..]
        };
        // The URL token (host/path/query/fragment) ends at whitespace or a
        // closing quote from the surrounding log line.
        let token_end = after_authority
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\''))
            .unwrap_or(after_authority.len());
        let token = &after_authority[..token_end];
        if let Some(pos) = token.find(['?', '#']) {
            url_redacted.push_str(&token[..pos]);
            if token.as_bytes()[pos] == b'?' {
                url_redacted.push_str("?[redacted]");
            } else {
                url_redacted.push_str("#[redacted]");
            }
        } else {
            url_redacted.push_str(token);
        }
        rest = &after_authority[token_end..];
    }
    url_redacted.push_str(rest);

    let lower = url_redacted.to_ascii_lowercase();
    if let Some(cut) = [".extraheader=", "authorization:", "proxy-authorization:"]
        .into_iter()
        .filter_map(|needle| lower.find(needle).map(|pos| pos + needle.len()))
        .min()
    {
        return format!("{}[redacted]", &url_redacted[..cut]);
    }
    url_redacted
}

fn redact_git_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(args.len());
    let mut hide_next = false;
    for arg in args {
        if hide_next {
            out.push("[redacted]".to_string());
            hide_next = false;
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        if lower.ends_with(".extraheader") {
            hide_next = true;
        }
        out.push(redact_git_text(arg));
    }
    out
}

/// Run git and require exit 0, returning trimmed stdout.
pub fn must_run(git_dir: &str, extra_env: &[String], args: &[String]) -> Result<String, String> {
    let out = run(git_dir, extra_env, args)?;
    if out.code != 0 {
        let safe_args = redact_git_args(args);
        return Err(format!(
            "git {} failed (exit {}): {}",
            safe_args.join(" "),
            out.code,
            redact_git_text(&out.stderr_lossy())
        ));
    }
    Ok(out.stdout_lossy())
}

/// Strip any `userinfo@` credentials from an HTTP(S) URL for use as a Git
/// `http.<url>.proxy` config key (queries/fragments are dropped).
fn url_without_userinfo(raw: &str) -> Option<String> {
    let (scheme, rest) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let path_end = rest[auth_end..]
        .find(['?', '#'])
        .map_or(rest.len(), |i| auth_end + i);
    if host.is_empty() || host.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    Some(format!(
        "{}://{host}{}",
        scheme.to_ascii_lowercase(),
        &rest[auth_end..path_end]
    ))
}

/// Validate an upstream URL, resolve its hostname against the SSRF denylist,
/// and return the `-c` Git prefix disabling redirects and pinning DNS. Every
/// validated HTTP(S) upstream URL (hostname or IP literal) has inherited proxy
/// and SSL-verification overrides neutralized (unless
/// `GRAFT_ALLOW_PROXY_UPSTREAM=1`).
pub fn network_git_prefix(upstream_url: &str) -> Result<Vec<String>, String> {
    let pins = graft_core::model::validate_repo_upstream_url_resolved_pins(upstream_url)?;
    let mut args = vec!["-c".to_string(), "http.followRedirects=false".to_string()];
    if !proxy_upstream_opt_in()
        && let Some(scoped) = url_without_userinfo(upstream_url)
    {
        let overrides = [
            "http.proxy=".to_string(),
            "https.proxy=".to_string(),
            format!("http.{scoped}.proxy="),
            "http.sslVerify=true".to_string(),
            format!("http.{scoped}.sslVerify=true"),
        ];
        for kv in overrides {
            args.push("-c".to_string());
            args.push(kv);
        }
    }
    for pin in pins {
        args.push("-c".to_string());
        args.push(format!("http.curloptResolve={pin}"));
    }
    Ok(args)
}

fn split_ref_line(line: &str, sep: char) -> Option<Ref> {
    let (oid, name) = line.split_once(sep)?;
    Some(Ref {
        name: name.trim().to_string(),
        oid: oid.trim().to_string(),
    })
}

// ---------------------------------------------------------------------------
// Repository lifecycle
// ---------------------------------------------------------------------------

/// Canonical `-c` configuration overrides for a Git service invocation.
///
/// This is the ONE source of truth for the virtual-ref `uploadpack.hideRefs`
/// view filter and the bundle-URI advertisement. Smart HTTP
/// (`httpdcompat::smart`) and the SSH transport (`ssh`) both build their
/// argument prefix through here so the two transports can never drift (#10).
/// The returned vector contains only `-c <key=value>` pairs; the caller appends
/// the subcommand and repository path.
#[must_use]
pub fn service_config_args(
    subcmd: &str,
    hide_ref_prefixes: &[String],
    show_all: bool,
    bundle_uri: &str,
) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    if subcmd == "upload-pack" {
        if !show_all {
            for p in hide_ref_prefixes {
                if !p.is_empty() {
                    args.push("-c".to_string());
                    args.push(format!("uploadpack.hideRefs={p}"));
                }
            }
        }
        if !bundle_uri.is_empty() {
            args.extend([
                "-c".to_string(),
                "uploadpack.advertiseBundleURIs=true".to_string(),
                "-c".to_string(),
                "bundle.version=1".to_string(),
                "-c".to_string(),
                "bundle.mode=any".to_string(),
                "-c".to_string(),
                format!("bundle.default.uri={bundle_uri}"),
            ]);
        }
    }
    args
}

/// Maximum pkt-line framed `git-upload-archive` request size (1 MiB),
/// shared by HTTP buffered/streaming and SSH transports.
pub const MAX_ARCHIVE_REQUEST_BYTES: usize = 1024 * 1024;

pub use graft_core::model::is_hidden_ref as is_hidden_ref_name;

fn is_hidden_archive_revision_with_head(
    rev: &str,
    hide_ref_prefixes: &[String],
    head_target: Option<&str>,
) -> bool {
    let trimmed = rev.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    if uses_upstream_shorthand(trimmed) {
        return true;
    }
    let mut base = trimmed;
    if let Some(idx) = base.find("@{") {
        base = &base[..idx];
    }
    base = base.split(['^', '~', ':']).next().unwrap_or(base);
    if base.is_empty() {
        return true;
    }
    if base == "@" || base == "HEAD" {
        return match head_target {
            Some(target) if !target.is_empty() => is_hidden_ref_name(target, hide_ref_prefixes),
            // Unknown/unresolvable HEAD target: fail closed.
            _ => true,
        };
    }
    if base.starts_with("refs/") {
        return is_hidden_ref_name(base, hide_ref_prefixes);
    }
    is_hidden_ref_name(&format!("refs/{base}"), hide_ref_prefixes)
        || is_hidden_ref_name(&format!("refs/heads/{base}"), hide_ref_prefixes)
        || is_hidden_ref_name(&format!("refs/tags/{base}"), hide_ref_prefixes)
        || is_hidden_ref_name(&format!("refs/remotes/{base}"), hide_ref_prefixes)
        || is_hidden_ref_name(&format!("refs/remotes/{base}/HEAD"), hide_ref_prefixes)
}

fn head_symref_target(git_dir: &Path) -> Option<String> {
    let raw = fs::read_to_string(git_dir.join("HEAD")).ok()?;
    let line = raw.lines().next()?.trim();
    line.strip_prefix("ref:")
        .map(|rest| rest.trim().to_string())
        .filter(|target| !target.is_empty())
}

/// Parse the pkt-line framed `git-upload-archive` request arguments.
/// Fails closed (`None`) on malformed/truncated/trailing pkt-line input.
#[must_use]
pub fn parse_upload_archive_arguments(body: &[u8]) -> Option<Vec<String>> {
    let mut args = Vec::new();
    let mut pos = 0usize;
    while pos < body.len() {
        if pos + 4 > body.len() {
            return None;
        }
        let hdr = &body[pos..pos + 4];
        if !hdr.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let len_str = std::str::from_utf8(hdr).ok()?;
        let len = usize::from_str_radix(len_str, 16).ok()?;
        pos += 4;
        if len == 0 {
            // Trailing bytes after a flush packet are malformed.
            return (pos == body.len()).then_some(args);
        }
        if len < 4 {
            return None;
        }
        let data_len = len - 4;
        if pos.checked_add(data_len)? > body.len() {
            return None;
        }
        let text = std::str::from_utf8(&body[pos..pos + data_len]).ok()?;
        pos += data_len;
        let text = text.strip_suffix('\n').unwrap_or(text);
        let arg = text.strip_prefix("argument ")?;
        args.push(arg.to_string());
    }
    // Missing flush packet = truncated request.
    None
}

/// Parsed result of a strict `git archive` / `git-upload-archive` argument
/// list: the first positional tree-ish (if any) and whether `--list`/`-l`
/// was requested (needed because `--list` legitimately has no tree-ish).
struct ParsedArchiveArgs<'a> {
    treeish: Option<&'a str>,
    list_requested: bool,
}

/// Long option table for `git archive`: `(canonical name, takes_value,
/// sets_list)`. Boolean options include their Git-generated `--no-*` negation.
const ARCHIVE_LONG_OPTIONS: &[(&str, bool, Option<bool>)] = &[
    ("--format", true, None),
    ("--prefix", true, None),
    ("--output", true, None),
    ("--mtime", true, None),
    ("--add-file", true, None),
    ("--add-virtual-file", true, None),
    ("--exec", true, None),
    ("--remote", true, None),
    ("--worktree-attributes", false, None),
    ("--list", false, Some(true)),
    ("--verbose", false, None),
    ("--no-worktree-attributes", false, None),
    ("--no-list", false, Some(false)),
    ("--no-verbose", false, None),
];

/// Resolve an exact or unambiguous Git-style abbreviated long option.
/// Unknown or ambiguous prefixes fail closed.
fn resolve_archive_long_option(name: &str) -> Result<(&'static str, bool, Option<bool>), String> {
    if let Some(exact) = ARCHIVE_LONG_OPTIONS.iter().find(|(n, _, _)| *n == name) {
        return Ok(*exact);
    }
    let matches: Vec<&(&str, bool, Option<bool>)> = ARCHIVE_LONG_OPTIONS
        .iter()
        .filter(|(n, _, _)| n.starts_with(name))
        .collect();
    match matches.as_slice() {
        [one] => Ok(**one),
        [] => Err(format!("unsupported upload-archive option {name:?}")),
        _ => Err(format!("ambiguous upload-archive option {name:?}")),
    }
}

/// Strict canonical parser for `git archive` / `git-upload-archive` options.
/// Supports Git's valid forms: clustered short flags (`-lv`, `-vl`, `-oFILE`),
/// negated boolean long options (`--no-*`), and unambiguous long-option
/// abbreviations. Unknown, ambiguous, malformed, or missing-value options fail
/// closed.
fn parse_upload_archive_args_strict(args: &[String]) -> Result<ParsedArchiveArgs<'_>, String> {
    let mut i = 0usize;
    let mut end_of_options = false;
    let mut list_requested = false;
    while i < args.len() {
        let arg = args[i].as_str();
        if !end_of_options {
            if arg == "--" {
                end_of_options = true;
                i += 1;
                continue;
            }
            if let Some(rest) = arg.strip_prefix("--") {
                let (short_name, inline_value) = match rest.split_once('=') {
                    Some((n, v)) => (format!("--{n}"), Some(v)),
                    None => (arg.to_string(), None),
                };
                let (name, takes_value, list_set) = resolve_archive_long_option(&short_name)?;
                if let Some(_v) = inline_value {
                    if !takes_value {
                        return Err(format!("option {name} does not take a value"));
                    }
                } else if takes_value {
                    i += 1;
                    if i >= args.len() {
                        return Err(format!("option {name} requires a value"));
                    }
                }
                if let Some(v) = list_set {
                    list_requested = v;
                }
                i += 1;
                continue;
            }
            if let Some(short) = arg.strip_prefix('-')
                && !short.is_empty()
            {
                let mut j = 0usize;
                let chars: Vec<char> = short.chars().collect();
                while j < chars.len() {
                    match chars[j] {
                        'l' => {
                            list_requested = true;
                            j += 1;
                        }
                        'v' | '0'..='9' => {
                            j += 1;
                        }
                        'o' => {
                            if j + 1 < chars.len() {
                                // Attached value (`-oFILE`): consume rest of arg.
                                j = chars.len();
                            } else {
                                i += 1;
                                if i >= args.len() {
                                    return Err("option -o requires a value".to_string());
                                }
                                j += 1;
                            }
                        }
                        _ => {
                            return Err(format!("unsupported upload-archive option {arg:?}"));
                        }
                    }
                }
                i += 1;
                continue;
            }
        }
        // First positional argument is the tree-ish; pathspecs after it are
        // not revision names and are ignored.
        return Ok(ParsedArchiveArgs {
            treeish: Some(arg),
            list_requested,
        });
    }
    Ok(ParsedArchiveArgs {
        treeish: None,
        list_requested,
    })
}

/// Extract the valid tree-ish positional argument from `git archive`
/// arguments (strict parser; returns `None` for malformed/unknown options).
#[cfg(test)]
#[must_use]
pub fn upload_archive_treeish(args: &[String]) -> Option<&str> {
    parse_upload_archive_args_strict(args)
        .ok()
        .and_then(|p| p.treeish)
}

/// Return a rejection reason when the default-view `git-upload-archive`
/// request is malformed or names a hidden ref as its tree-ish. The implicit
/// `refs/graft/` hiding is always enforced, even with no configured prefixes.
/// HEAD is rejected conservatively when no repository is supplied.
#[cfg(test)]
#[must_use]
pub fn upload_archive_hidden_ref(body: &[u8], hide_ref_prefixes: &[String]) -> Option<String> {
    upload_archive_hidden_ref_with_dir(None, body, hide_ref_prefixes)
}

/// Repository-aware variant of [`upload_archive_hidden_ref`] that resolves a
/// `HEAD` tree-ish against the repository's `HEAD` symref and rejects it when
/// that symref points at a hidden ref.
#[must_use]
pub fn upload_archive_hidden_ref_in(
    git_dir: &Path,
    body: &[u8],
    hide_ref_prefixes: &[String],
) -> Option<String> {
    upload_archive_hidden_ref_with_dir(Some(git_dir), body, hide_ref_prefixes)
}

fn upload_archive_hidden_ref_with_dir(
    git_dir: Option<&Path>,
    body: &[u8],
    hide_ref_prefixes: &[String],
) -> Option<String> {
    let args = match parse_upload_archive_arguments(body) {
        Some(args) => args,
        None => return Some("malformed git-upload-archive request".to_string()),
    };
    let parsed = match parse_upload_archive_args_strict(&args) {
        Ok(p) => p,
        Err(e) => return Some(format!("invalid git-upload-archive request: {e}")),
    };
    let treeish = match parsed.treeish {
        Some(treeish) => treeish,
        None => {
            if parsed.list_requested {
                return None;
            }
            return Some("git-upload-archive request is missing a tree-ish".to_string());
        }
    };
    if treeish.trim().is_empty() {
        return Some("empty tree-ish is not accessible in the default view".to_string());
    }
    let head_target = git_dir.and_then(head_symref_target);
    if is_hidden_archive_revision_with_head(treeish, hide_ref_prefixes, head_target.as_deref()) {
        Some(format!(
            "hidden ref {treeish:?} is not accessible in the default view"
        ))
    } else {
        None
    }
}

/// Closed gating policy for `uploadpack.allowRefInWant`.
///
/// Upstream Git 2.52.0 ships a shallow `wanted-refs` ordering bug that corrupts
/// ref-in-want fetches; that exact release is therefore disabled. Every other
/// version at or above 2.22.0 (when the feature is available) is enabled,
/// including the fixed 2.52.1+ / 2.53.x line. Unparseable or pre-2.22 hosts
/// fail closed to `DisabledForBuggyGit`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefInWantPolicy {
    /// Emit `uploadpack.allowRefInWant=false` (buggy/unknown/old git).
    DisabledForBuggyGit {},
    /// Emit `uploadpack.allowRefInWant=true` (fixed modern git).
    Enabled {},
}

impl RefInWantPolicy {
    /// The exact git-config boolean value for this policy.
    #[must_use]
    pub fn as_git_bool(self) -> &'static str {
        match self {
            RefInWantPolicy::DisabledForBuggyGit {} => "false",
            RefInWantPolicy::Enabled {} => "true",
        }
    }
}

/// Parse `git version MAJOR.MINOR.PATCH...` into a `(major, minor, patch)`
/// triple. Returns `None` for any unparseable input.
fn parse_git_version(version_output: &str) -> Option<(u64, u64, u64)> {
    let token = version_output
        .split_whitespace()
        .nth(2)
        .or_else(|| version_output.split_whitespace().next())?;
    let mut segments = token.split('.');
    let major = leading_number(segments.next()?)?;
    let minor = leading_number(segments.next().unwrap_or("0"))?;
    let patch = leading_number(segments.next().unwrap_or("0")).unwrap_or(0);
    Some((major, minor, patch))
}

/// Parse the leading ASCII-digit run of a version segment (e.g. `3rc0` -> 3).
fn leading_number(segment: &str) -> Option<u64> {
    let digits: String = segment.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<u64>().ok()
    }
}

/// Pure version-to-policy decision used by unit tests and the host probe.
#[must_use]
pub fn ref_in_want_policy_for_git_version(version_output: &str) -> RefInWantPolicy {
    let Some((major, minor, patch)) = parse_git_version(version_output) else {
        return RefInWantPolicy::DisabledForBuggyGit {};
    };
    let version = (major, minor, patch);
    // 2.52.0 is the known-buggy release; its fix landed in 2.52.1.
    if version == (2, 52, 0) {
        return RefInWantPolicy::DisabledForBuggyGit {};
    }
    // Feature is available from 2.22.0 onward; everything newer except the
    // exact buggy 2.52.0 is considered fixed/safe.
    if version >= (2, 22, 0) {
        RefInWantPolicy::Enabled {}
    } else {
        RefInWantPolicy::DisabledForBuggyGit {}
    }
}

static REF_IN_WANT_POLICY: std::sync::OnceLock<RefInWantPolicy> = std::sync::OnceLock::new();

/// Probe the host `git --version` once and cache the policy for the process.
pub fn current_ref_in_want_policy() -> RefInWantPolicy {
    *REF_IN_WANT_POLICY.get_or_init(|| {
        let output = Command::new("git")
            .arg("--version")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        ref_in_want_policy_for_git_version(&output)
    })
}

/// Create a bare repository (reftable when supported, files fallback) and apply
/// the Smart HTTP / bundle / hook configuration.
pub fn init_bare(
    git_dir: &str,
    default_branch: &str,
    hooks_dir: &str,
    bundle_uri: &str,
) -> Result<(), String> {
    let parent = Path::new(git_dir)
        .parent()
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("mkdir parent: {e}"))?;

    let branch = if default_branch.is_empty() {
        "main"
    } else {
        default_branch
    };

    if !Path::new(git_dir).join("HEAD").exists() {
        let primary = vec![
            "init".to_string(),
            "--bare".to_string(),
            "--initial-branch".to_string(),
            branch.to_string(),
            "--ref-format=reftable".to_string(),
            git_dir.to_string(),
        ];
        if let Err(first) = must_run("", &[], &primary) {
            let fallback = vec![
                "init".to_string(),
                "--bare".to_string(),
                "--initial-branch".to_string(),
                branch.to_string(),
                git_dir.to_string(),
            ];
            must_run("", &[], &fallback).map_err(|e2| format!("{first}; fallback: {e2}"))?;
        }
    }

    let mut configs: Vec<(String, String)> = vec![
        ("http.receivepack".into(), "true".into()),
        ("http.uploadpack".into(), "true".into()),
        // #9: serve `git archive --remote=http://...` out of the box. The
        // smart layer additionally gates on this key via service_enabled.
        ("http.uploadarchive".into(), "true".into()),
        ("uploadpack.allowFilter".into(), "true".into()),
        ("uploadpack.allowAnySHA1InWant".into(), "true".into()),
        ("uploadpack.allowTipSHA1InWant".into(), "true".into()),
        // Dynamic gating: disable ref-in-want only for the buggy 2.52.0
        // shallow ordering regression (and unknown/old hosts); enable on
        // fixed modern Git (see RefInWantPolicy).
        (
            "uploadpack.allowRefInWant".into(),
            current_ref_in_want_policy().as_git_bool().into(),
        ),
        ("transfer.advertiseSID".into(), "true".into()),
        ("receive.advertisePushOptions".into(), "true".into()),
        ("receive.procReceiveRefs".into(), "refs/for/".into()),
        ("gc.auto".into(), "0".into()),
    ];
    if !bundle_uri.is_empty() {
        configs.extend([
            (
                "uploadpack.advertiseBundleURIs".to_string(),
                "true".to_string(),
            ),
            ("bundle.version".to_string(), "1".to_string()),
            ("bundle.mode".to_string(), "any".to_string()),
            ("bundle.default.uri".to_string(), bundle_uri.to_string()),
        ]);
    }
    if !hooks_dir.is_empty() {
        configs.push(("core.hooksPath".to_string(), hooks_dir.to_string()));
        // Marker paired with the DP-installed hooks directory so the local
        // config preflight can distinguish our own receive hooks from an
        // arbitrary local `core.hooksPath` override.
        configs.push(("graft.trustedHookspath".to_string(), hooks_dir.to_string()));
    }
    for (k, v) in &configs {
        must_run(git_dir, &[], &["config".into(), k.clone(), v.clone()])?;
    }
    // Reconcile the advertised default branch on every ensure_repo call so a
    // PATCHed default_branch takes effect immediately on an existing bare ODB.
    if !branch.is_empty() {
        must_run(
            git_dir,
            &[],
            &[
                "symbolic-ref".into(),
                "HEAD".into(),
                format!("refs/heads/{branch}"),
            ],
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Refs
// ---------------------------------------------------------------------------

/// True when `rev` is a safe direct ref path under `refs/` (no traversal or
/// revision expression operators) eligible for lock-free loose-ref fast-path.
fn is_direct_ref_name(rev: &str) -> bool {
    rev.starts_with("refs/")
        && !rev.contains("..")
        && !rev.bytes().any(|b| {
            matches!(
                b,
                b'^' | b'~'
                    | b'@'
                    | b':'
                    | b'\\'
                    | b'*'
                    | b'?'
                    | b'['
                    | b' '
                    | b'\t'
                    | b'\r'
                    | b'\n'
            )
        })
}

pub(crate) fn is_hex_oid(s: &str) -> bool {
    graft_core::model::is_hex_oid(s)
}

fn validate_git_rev_arg(rev: &str) -> Result<(), String> {
    graft_core::model::validate_git_revision(rev)
}

/// Resolve a revision to an OID. `Ok((oid, false))` for an unknown revision.
///
/// Resolve a revision to its 40-char OID. Returns `(oid, found)`.
///
/// Fast-paths plain loose refs (`refs/...`) via a direct file read for `files`
/// repos and uses the atomic `reftable/tables.list` version stamp for reftable
/// repos when `extra_env` is empty, avoiding `git rev-parse` subprocesses on
/// hot read/cache-check paths with zero staleness.
pub fn resolve_ref(
    git_dir: &str,
    extra_env: &[String],
    rev: &str,
) -> Result<(String, bool), String> {
    validate_git_rev_arg(rev)?;
    let dir = Path::new(git_dir);
    let rt_stamp = crate::read_cache::reftable_ref_stamp(dir, extra_env, rev);
    if let Some(ref stamp) = rt_stamp
        && let Some(oid) =
            crate::read_cache::get_cached_ref(dir, rev, crate::read_cache::RefKind::Ref {}, stamp)
    {
        return Ok((oid, true));
    }
    if extra_env.is_empty()
        && rt_stamp.is_none()
        && is_direct_ref_name(rev)
        && !dir.join("reftable").is_dir()
        && let Ok(raw) = fs::read_to_string(dir.join(rev))
    {
        let trimmed = raw.trim();
        if is_hex_oid(trimmed) {
            return Ok((trimmed.to_string(), true));
        }
    }
    let out = run(
        git_dir,
        extra_env,
        &[
            "rev-parse".into(),
            "--verify".into(),
            "--quiet".into(),
            "--end-of-options".into(),
            rev.into(),
        ],
    )?;
    if out.code == 1 {
        return Ok((String::new(), false));
    }
    if out.code != 0 {
        return Err(out.stderr_lossy());
    }
    let oid = out.stdout_lossy().trim().to_string();
    if let Some(stamp) = rt_stamp {
        crate::read_cache::put_cached_ref_if_fresh(
            dir,
            rev,
            crate::read_cache::RefKind::Ref {},
            stamp,
            oid.clone(),
        );
    }
    Ok((oid, true))
}

/// Atomic-ish ref update (or delete when `new_oid` is the 40-zero OID) with
/// optional expected old OID (#19).
pub fn update_ref(
    git_dir: &str,
    ref_name: &str,
    new_oid: &str,
    old_oid: &str,
) -> Result<(), String> {
    if !ref_name.starts_with("refs/") || ref_name.contains('\0') {
        return Err(format!("invalid ref name: {ref_name:?}"));
    }
    if !is_hex_oid(new_oid) {
        return Err(format!("invalid new OID: {new_oid:?}"));
    }
    if !old_oid.is_empty() && !is_hex_oid(old_oid) {
        return Err(format!("invalid old OID: {old_oid:?}"));
    }
    let zero_oid = "0000000000000000000000000000000000000000";
    let args = if new_oid == zero_oid {
        let mut a = vec![
            "update-ref".to_string(),
            "-d".to_string(),
            ref_name.to_string(),
        ];
        if !old_oid.is_empty() {
            a.push(old_oid.to_string());
        }
        a
    } else {
        let mut a = vec![
            "update-ref".to_string(),
            ref_name.to_string(),
            new_oid.to_string(),
        ];
        if !old_oid.is_empty() {
            a.push(old_oid.to_string());
        }
        a
    };
    must_run(git_dir, &[], &args).map(|_| ())
}

/// Delete 1..N refs in one `git update-ref --stdin -z` transaction.
pub fn delete_refs_batch(git_dir: &str, ref_names: &[&str]) -> Result<usize, String> {
    if ref_names.is_empty() {
        return Ok(0);
    }
    let mut stdin: Vec<u8> = Vec::with_capacity(ref_names.len() * 48);
    for &name in ref_names {
        if name.is_empty() || name.contains('\0') {
            return Err(format!("invalid ref name for batch delete: {name:?}"));
        }
        stdin.extend_from_slice(b"delete ");
        stdin.extend_from_slice(name.as_bytes());
        stdin.extend_from_slice(b"\0\0");
    }
    let out = run_with_stdin(
        git_dir,
        &[],
        &["update-ref".into(), "--stdin".into(), "-z".into()],
        Some(&stdin),
    )?;
    if out.code != 0 {
        return Err(format!(
            "git update-ref --stdin -z failed: {}",
            out.stderr_lossy()
        ));
    }
    Ok(ref_names.len())
}

/// List all refs as `(oid, name)`.
pub(crate) fn list_replace_refs_raw(git_dir: &str) -> Result<Vec<u8>, String> {
    let out = run(
        git_dir,
        &[],
        &[
            "for-each-ref".into(),
            "--format=%(objectname) %(refname)".into(),
            "refs/replace/".into(),
        ],
    )?;
    if out.code != 0 {
        return Err(out.stderr_lossy());
    }
    Ok(out.stdout)
}

pub(crate) fn object_exists(git_dir: &str, oid: &str) -> bool {
    is_hex_oid(oid)
        && run(git_dir, &[], &["cat-file".into(), "-e".into(), oid.into()])
            .is_ok_and(|o| o.code == 0)
}

pub fn list_refs(git_dir: &str) -> Result<Vec<Ref>, String> {
    let dir = Path::new(git_dir);
    let rt_stamp = crate::read_cache::reftable_stamp(dir);
    if let Some(ref stamp) = rt_stamp
        && let Some(refs) = crate::read_cache::get_cached_refs_list(dir, stamp)
    {
        return Ok(refs);
    }
    let out = must_run(
        git_dir,
        &[],
        &[
            "for-each-ref".into(),
            "--format=%(objectname) %(refname)".into(),
        ],
    )?;
    let refs = parse_ref_lines(&out, ' ');
    if let Some(stamp) = rt_stamp {
        crate::read_cache::put_cached_refs_list_if_fresh(dir, stamp, refs.clone());
    }
    Ok(refs)
}

/// List remote heads via `git ls-remote --heads`.
pub fn ls_remote_heads(upstream_url: &str) -> Result<Vec<Ref>, String> {
    let mut args = network_git_prefix(upstream_url)?;
    args.extend([
        "ls-remote".to_string(),
        "--heads".to_string(),
        "--".to_string(),
        upstream_url.to_string(),
    ]);
    let out = must_run("", &[], &args)?;
    Ok(parse_ref_lines(&out, '\t'))
}

/// List remote `refs/heads/*` plus specific `refs/pull/<n>/head` refs in a
/// single `git ls-remote` roundtrip (chunked if >100 PRs). Missing PR refs are
/// simply absent from the returned map, avoiding futile `git fetch` bisection.
pub fn ls_remote_heads_and_prs(
    upstream_url: &str,
    pr_numbers: &[i64],
) -> Result<(Vec<Ref>, std::collections::BTreeMap<i64, String>), String> {
    let prefix = network_git_prefix(upstream_url)?;
    if pr_numbers.is_empty() {
        return Ok((
            ls_remote_heads(upstream_url)?,
            std::collections::BTreeMap::new(),
        ));
    }
    let mut heads = Vec::new();
    let mut pr_oids = std::collections::BTreeMap::new();
    for (chunk_idx, chunk) in pr_numbers.chunks(100).enumerate() {
        let mut args = prefix.clone();
        args.extend([
            "ls-remote".to_string(),
            "--".to_string(),
            upstream_url.to_string(),
        ]);
        if chunk_idx == 0 {
            args.push("refs/heads/*".to_string());
        }
        for n in chunk {
            args.push(format!("refs/pull/{n}/head"));
        }
        let out = must_run("", &[], &args)?;
        for r in parse_ref_lines(&out, '\t') {
            if r.name.starts_with("refs/heads/") {
                heads.push(r);
            } else if let Some(rest) = r.name.strip_prefix("refs/pull/")
                && let Some(num_str) = rest.strip_suffix("/head")
                && let Ok(n) = num_str.parse::<i64>()
            {
                pr_oids.insert(n, r.oid);
            }
        }
    }
    Ok((heads, pr_oids))
}

fn parse_ref_lines(out: &str, sep: char) -> Vec<Ref> {
    let mut refs = Vec::new();
    for line in out.split('\n') {
        let line = line.trim_end();
        if line.is_empty() {
            continue;
        }
        if let Some(r) = split_ref_line(line, sep) {
            refs.push(r);
        }
    }
    refs
}

/// List refs under a prefix.
pub fn list_refs_by_prefix(git_dir: &str, prefix: &str) -> Result<Vec<Ref>, String> {
    let out = must_run(
        git_dir,
        &[],
        &[
            "for-each-ref".into(),
            "--format=%(objectname) %(refname)".into(),
            prefix.into(),
        ],
    )?;
    Ok(parse_ref_lines(&out, ' '))
}

// ---------------------------------------------------------------------------
// Commits / diffs / blobs
// ---------------------------------------------------------------------------

/// Read commit metadata via a unit-separated `show -s` format.
pub fn commit_info(git_dir: &str, extra_env: &[String], rev: &str) -> Result<CommitMeta, String> {
    validate_git_rev_arg(rev)?;
    let format = "%H\x1f%T\x1f%P\x1f%an\x1f%ae\x1f%aI\x1f%s\x1f%b";
    // The format MUST be passed as `--format=...`; a bare `%H…` positional is
    // interpreted by `git show` as a revision and fails (exit 128).
    let out = must_run(
        git_dir,
        extra_env,
        &[
            "show".into(),
            "-s".into(),
            format!("--format={format}"),
            "--end-of-options".into(),
            rev.into(),
        ],
    )?;
    let parts: Vec<&str> = out.split('\x1f').collect();
    if parts.len() < 8 {
        return Err(format!("unexpected commit format for {rev}"));
    }
    let parents = if parts[2].trim().is_empty() {
        Vec::new()
    } else {
        parts[2].split_whitespace().map(str::to_string).collect()
    };
    Ok(CommitMeta {
        oid: parts[0].trim().to_string(),
        tree_oid: parts[1].trim().to_string(),
        parents,
        author_name: parts[3].to_string(),
        author_email: parts[4].to_string(),
        author_date: parts[5].to_string(),
        subject: parts[6].to_string(),
        body: parts[7].trim().to_string(),
    })
}

/// Find the merge base of two revisions.
pub fn merge_base(
    git_dir: &str,
    extra_env: &[String],
    a: &str,
    b: &str,
) -> Result<(String, bool), String> {
    validate_git_rev_arg(a)?;
    validate_git_rev_arg(b)?;
    let out = run(
        git_dir,
        extra_env,
        &[
            "merge-base".into(),
            "--end-of-options".into(),
            a.into(),
            b.into(),
        ],
    )?;
    if out.code == 1 {
        return Ok((String::new(), false));
    }
    if out.code != 0 {
        return Err(out.stderr_lossy());
    }
    Ok((out.stdout_lossy().trim().to_string(), true))
}

/// Endpoint-only name-status diff summary (`base..head` two-tree comparison).
///
/// Unlike [`diff_stat`], this skips `rev-list` and per-commit `-m`/`--root`
/// expansion so PR blast/file summaries never explode on merge parents or
/// shallow history boundaries.
pub fn diff_stat_endpoints(
    git_dir: &str,
    extra_env: &[String],
    base: &str,
    head: &str,
) -> Result<DiffStat, String> {
    diff_stat_endpoints_inner(git_dir, extra_env, base, head).map(|(ds, _)| ds)
}

/// Name-status diff summary (`diff-stat`) including paths touched in
/// intermediate commits.
///
/// Always diffs against Git's canonical empty tree for root/initial pushes
/// (never `diff-tree --root`, which is empty for merge commits) and parses
/// NUL-delimited `-z` records so newlines/non-ASCII/quoted filenames cannot be
/// split or spoofed.
pub fn diff_stat(
    git_dir: &str,
    extra_env: &[String],
    base: &str,
    head: &str,
) -> Result<DiffStat, String> {
    let (mut ds, mut seen) = diff_stat_endpoints_inner(git_dir, extra_env, base, head)?;
    // Protected-path enforcement and blast analysis must see every path
    // touched by ANY intermediate commit in the pushed range, not only the
    // two-dot endpoints: an edit reverted by `head` still entered history.
    let spec = range_spec(base, head);
    let commits = rev_list_commits(git_dir, extra_env, &spec)?;
    for change in collect_diff_tree_changes(git_dir, extra_env, &commits)? {
        if !change.path.is_empty() && seen.insert(change.path.clone()) {
            ds.all.push(change.path);
        }
    }
    Ok(ds)
}

fn diff_stat_endpoints_inner(
    git_dir: &str,
    extra_env: &[String],
    base: &str,
    head: &str,
) -> Result<(DiffStat, std::collections::HashSet<String>), String> {
    validate_git_rev_arg(head)?;
    let has_base = !base.is_empty() && base != ZERO_OID;
    let base_rev = if has_base {
        validate_git_rev_arg(base)?;
        base.to_string()
    } else {
        EMPTY_TREE_OID.to_string()
    };
    let args = vec![
        "diff-tree".to_string(),
        "--no-commit-id".to_string(),
        "--name-status".to_string(),
        "-r".to_string(),
        "-z".to_string(),
        "-M".to_string(),
        "--end-of-options".to_string(),
        base_rev,
        head.to_string(),
    ];
    let out = must_run(git_dir, extra_env, &args).map_err(|e| format!("diff-tree failed: {e}"))?;
    let mut ds = DiffStat::default();
    let mut seen = std::collections::HashSet::new();
    let tokens: Vec<&str> = out.split('\0').collect();
    let mut push_all = |path: &str| {
        if !path.is_empty() && seen.insert(path.to_string()) {
            ds.all.push(path.to_string());
        }
    };
    let mut i = 0;
    while i < tokens.len() {
        let status = tokens[i];
        if status.is_empty() {
            i += 1;
            continue;
        }
        let Some(&kind) = status.as_bytes().first() else {
            i += 1;
            continue;
        };
        if kind == b'R' || kind == b'C' {
            if i + 2 >= tokens.len() {
                break;
            }
            let old_path = tokens[i + 1];
            let new_path = tokens[i + 2];
            i += 3;
            if !new_path.is_empty() {
                push_all(new_path);
                ds.modified.push(new_path.to_string());
            }
            if kind == b'R' && !old_path.is_empty() {
                push_all(old_path);
                ds.deleted.push(old_path.to_string());
            }
            continue;
        }
        if i + 1 >= tokens.len() {
            break;
        }
        let path = tokens[i + 1];
        i += 2;
        if path.is_empty() {
            continue;
        }
        push_all(path);
        if kind == b'A' {
            ds.added.push(path.to_string());
        } else if kind == b'D' {
            ds.deleted.push(path.to_string());
        } else {
            ds.modified.push(path.to_string());
        }
    }
    Ok((ds, seen))
}

fn range_spec(base: &str, head: &str) -> String {
    if base.is_empty() || base == ZERO_OID {
        head.to_string()
    } else {
        format!("{base}..{head}")
    }
}

fn is_zero_oid(oid: &str) -> bool {
    !oid.is_empty() && oid.bytes().all(|b| b == b'0')
}

/// List commit OIDs reachable from `spec` (`base..head` or `head` for root).
fn rev_list_commits(
    git_dir: &str,
    extra_env: &[String],
    spec: &str,
) -> Result<Vec<String>, String> {
    let out = run(git_dir, extra_env, &["rev-list".into(), spec.to_string()])?;
    if out.code != 0 {
        return Err(format!("git rev-list failed: {}", out.stderr_lossy()));
    }
    Ok(out
        .stdout_lossy()
        .split_whitespace()
        .filter(|s| is_hex_oid(s))
        .map(str::to_string)
        .collect())
}

struct RawDiffChange {
    old_oid: String,
    new_oid: String,
    path: String,
}

fn load_shallow_oids(git_dir: &str) -> std::collections::HashSet<String> {
    if git_dir.is_empty() {
        return std::collections::HashSet::new();
    }
    let Ok(raw) = fs::read_to_string(Path::new(git_dir).join("shallow")) else {
        return std::collections::HashSet::new();
    };
    raw.lines()
        .map(str::trim)
        .filter(|oid| is_hex_oid(oid))
        .map(str::to_string)
        .collect()
}

/// Collect every `(old_oid, new_oid, path)` raw-diff record across each
/// commit by piping the commit list through one NUL-delimited
/// `git diff-tree --stdin --root -m -r -z --no-renames --raw --no-commit-id`
/// invocation. Shallow boundary commits are skipped so `--root` never diffs a
/// truncated history snapshot against the empty tree. Paths are emitted raw
/// (never C-quoted) so quotes, `\r`, `\n`, and leading spaces survive exactly.
fn collect_diff_tree_changes(
    git_dir: &str,
    extra_env: &[String],
    commits: &[String],
) -> Result<Vec<RawDiffChange>, String> {
    if commits.is_empty() {
        return Ok(Vec::new());
    }
    let shallow = load_shallow_oids(git_dir);
    let mut stdin = String::with_capacity(commits.len() * 42);
    for c in commits {
        if !shallow.contains(c.as_str()) {
            stdin.push_str(c);
            stdin.push('\n');
        }
    }
    if stdin.is_empty() {
        return Ok(Vec::new());
    }
    let out = run_with_stdin(
        git_dir,
        extra_env,
        &[
            "diff-tree".into(),
            "--stdin".into(),
            "--root".into(),
            "-m".into(),
            "-r".into(),
            "-z".into(),
            "--no-renames".into(),
            "--raw".into(),
            "--no-commit-id".into(),
        ],
        Some(stdin.as_bytes()),
    )?;
    if out.code != 0 {
        return Err(format!(
            "git diff-tree --stdin failed: {}",
            out.stderr_lossy()
        ));
    }
    let tokens: Vec<&[u8]> = out.stdout.split(|&b| b == 0).collect();
    let mut changes = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let meta = tokens[i];
        if meta.is_empty() || meta.first() != Some(&b':') {
            i += 1;
            continue;
        }
        if i + 1 >= tokens.len() {
            break;
        }
        let path = String::from_utf8_lossy(tokens[i + 1]).into_owned();
        i += 2;
        let meta = String::from_utf8_lossy(meta);
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 5 || path.is_empty() {
            continue;
        }
        changes.push(RawDiffChange {
            old_oid: parts[2].to_string(),
            new_oid: parts[3].to_string(),
            path,
        });
    }
    Ok(changes)
}

fn push_oid_path(map: &mut std::collections::HashMap<String, Vec<String>>, oid: &str, path: &str) {
    if path.is_empty() || !is_hex_oid(oid) || is_zero_oid(oid) {
        return;
    }
    let paths = map.entry(oid.to_string()).or_default();
    if !paths.iter().any(|existing| existing == path) {
        paths.push(path.to_string());
    }
}

/// Spawn a git subcommand with stdout piped for incremental streaming.
fn spawn_piped(git_dir: &str, extra_env: &[String], args: &[String]) -> Result<Child, String> {
    let mut full: Vec<String> = Vec::with_capacity(args.len() + 2);
    if !git_dir.is_empty() {
        full.push("--git-dir".to_string());
        full.push(git_dir.to_string());
    }
    full.extend(args.iter().cloned());
    let mut cmd = Command::new("git");
    cmd.args(&full);
    apply_env(&mut cmd, extra_env);
    if is_local_odb_read(git_dir, extra_env, args) {
        apply_isolated_git_env(&mut cmd, extra_env);
    }
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd.spawn().map_err(|e| format!("failed to spawn git: {e}"))
}

fn kill_wait(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

/// RAII guard ensuring a child `git` process is killed and reaped on EVERY
/// return path (including `?` errors) so no zombie processes leak.
struct ChildReaper {
    child: Option<Child>,
}

impl ChildReaper {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child reaper already disarmed")
    }

    fn into_child(mut self) -> Child {
        self.child.take().expect("child reaper already disarmed")
    }
}

impl Drop for ChildReaper {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            kill_wait(child);
        }
    }
}

fn reject(
    code: &str,
    rule_id: &str,
    summary: impl Into<String>,
    paths: Vec<String>,
) -> QuarantineFinding {
    QuarantineFinding {
        allowed: false,
        code: code.to_string(),
        rule_id: rule_id.to_string(),
        summary: summary.into(),
        paths,
    }
}

/// Parameters for a full streaming quarantine scan (#30).
#[derive(Debug, Clone)]
pub struct QuarantineScanParams<'a> {
    pub git_dir: &'a str,
    pub extra_env: &'a [String],
    pub base: &'a str,
    pub head: &'a str,
    pub privacy_literals: &'a [String],
    pub reject_ai_trailer: bool,
    pub max_blob_bytes: u64,
    pub max_scan_bytes: u64,
    pub custom_rules: &'a [CustomScanRule],
    pub exclude_globs: &'a [String],
}

/// Full streaming quarantine scan (#30).
///
/// Runs inside the caller's `extra_env` (which carries `GIT_QUARANTINE_PATH`),
/// so rejected objects never migrate into the bare ODB. Every commit message
/// is scanned with no commit-count cap; oversized blobs and over-budget
/// streams fail closed with explicit codes.
pub fn streaming_quarantine_scan(
    params: &QuarantineScanParams<'_>,
) -> Result<QuarantineFinding, String> {
    validate_git_rev_arg(params.head)?;
    if !params.base.is_empty() && params.base != ZERO_OID {
        validate_git_rev_arg(params.base)?;
    }
    let rules: Vec<CompiledCustomRule> = compile_custom_rules(params.custom_rules)?;
    let spec = range_spec(params.base, params.head);

    // Stage 1: every commit message in the range, streamed and budgeted.
    let msg_finding = scan_commit_messages_stream(
        params.git_dir,
        params.extra_env,
        &spec,
        params.max_scan_bytes,
        params.privacy_literals,
        params.reject_ai_trailer,
        &rules,
    )?;
    if let Some(f) = msg_finding {
        return Ok(f);
    }

    // Stage 2: newly introduced blobs vs the configured size cap, plus raw
    // blob content scanning for every new blob reachable from the range.
    let blob_finding = scan_blobs(params, &spec, &rules)?;
    if let Some(f) = blob_finding {
        return Ok(f);
    }

    // Stage 3: streaming added-line diff content scan with excludes + budget.
    let diff_finding = scan_diff_stream(params, &rules)?;
    Ok(diff_finding.unwrap_or_else(|| QuarantineFinding {
        allowed: true,
        code: String::new(),
        rule_id: String::new(),
        summary: String::new(),
        paths: Vec::new(),
    }))
}

fn scan_commit_messages_stream(
    git_dir: &str,
    extra_env: &[String],
    spec: &str,
    max_scan_bytes: u64,
    privacy_literals: &[String],
    reject_ai_trailer: bool,
    rules: &[CompiledCustomRule],
) -> Result<Option<QuarantineFinding>, String> {
    let mut child = spawn_piped(
        git_dir,
        extra_env,
        &["log".into(), "--format=%B%x1e".into(), spec.into()],
    )?;
    let stdout = child.stdout.take().ok_or("git log stdout unavailable")?;
    let mut reader = BufReader::new(stdout);
    let mut buf: Vec<u8> = Vec::new();
    let mut total: u64 = 0;
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read git log: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_scan_bytes {
            kill_wait(child);
            return Ok(Some(reject(
                "scan_budget_exceeded",
                "max-scan-bytes",
                format!(
                    "commit-message stream exceeded max_scan_bytes={max_scan_bytes}; \
                     aborting fail-closed (no silent truncation)"
                ),
                Vec::new(),
            )));
        }
        let line = String::from_utf8_lossy(&buf).into_owned();
        if let Some(rule_id) = secret_rule_id(&line, privacy_literals) {
            kill_wait(child);
            return Ok(Some(reject(
                "privacy_violation",
                rule_id,
                format!("commit message matched secret/privacy rule {rule_id}"),
                Vec::new(),
            )));
        }
        if reject_ai_trailer && ai_trailer_present(&line) {
            kill_wait(child);
            return Ok(Some(reject(
                "ai_trailer",
                "zero-co-author-trailer",
                "commit message contains forbidden AI attribution / Co-Authored-By trailer",
                Vec::new(),
            )));
        }
        for rule in rules {
            if rule.matches(&line) {
                kill_wait(child);
                return Ok(Some(reject(
                    "custom_rule",
                    &rule.rule.id,
                    format!("commit message matched custom scan rule {}", rule.rule.id),
                    Vec::new(),
                )));
            }
        }
    }
    let status = child.wait().map_err(|e| format!("git log wait: {e}"))?;
    if !status.success() {
        return Err("git log failed while scanning commit messages".to_string());
    }
    Ok(None)
}

type ScannedBlob = (String, String, u64);

/// Map every blob OID reachable at `rev` to all of its tree paths using
/// NUL-delimited `ls-tree -r -z` output (no quoting, exact leading spaces).
fn list_tree_blob_paths(
    git_dir: &str,
    extra_env: &[String],
    rev: &str,
) -> Result<std::collections::HashMap<String, Vec<String>>, String> {
    validate_git_rev_arg(rev)?;
    let out = run(
        git_dir,
        extra_env,
        &["ls-tree".into(), "-r".into(), "-z".into(), rev.to_string()],
    )?;
    if out.code != 0 {
        return Err(format!("git ls-tree -r -z failed: {}", out.stderr_lossy()));
    }
    let mut map: std::collections::HashMap<String, Vec<String>> = std::collections::HashMap::new();
    for rec in out.stdout.split(|&b| b == 0) {
        if rec.is_empty() {
            continue;
        }
        let Some(tab) = rec.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let meta = String::from_utf8_lossy(&rec[..tab]);
        let parts: Vec<&str> = meta.split_whitespace().collect();
        if parts.len() < 3 || parts[1] != "blob" {
            continue;
        }
        let oid = parts[2].to_string();
        let path = String::from_utf8_lossy(&rec[tab + 1..]).into_owned();
        let paths = map.entry(oid).or_default();
        if !paths.iter().any(|p| p == &path) {
            paths.push(path);
        }
    }
    Ok(map)
}

/// True only when there is at least one path and every path is non-empty and
/// matched by an exclude glob.
fn all_paths_excluded(paths: &[String], globs: &[String]) -> bool {
    !paths.is_empty()
        && paths
            .iter()
            .all(|p| !p.is_empty() && path_excluded(p, globs))
}

fn scan_blobs(
    params: &QuarantineScanParams<'_>,
    spec: &str,
    rules: &[CompiledCustomRule],
) -> Result<Option<QuarantineFinding>, String> {
    let git_dir = params.git_dir;
    let extra_env = params.extra_env;
    // Enumerate every object reachable from the range (OIDs only; raw path
    // parsing via rev-list is deliberately unused because rev-list emits only
    // the first tree path and never C-quotes paths).
    let listed = run(
        git_dir,
        extra_env,
        &[
            "-c".into(),
            "core.quotePath=false".into(),
            "rev-list".into(),
            "--objects".into(),
            "--no-object-names".into(),
            spec.into(),
        ],
    )?;
    if listed.code != 0 {
        return Err(format!(
            "git rev-list --objects failed: {}",
            listed.stderr_lossy()
        ));
    }
    let mut oids: Vec<String> = Vec::new();
    let mut seen_oids: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut range_oids: std::collections::HashSet<String> = std::collections::HashSet::new();
    for line in listed.stdout_lossy().lines() {
        let oid = line.trim();
        if !is_hex_oid(oid) {
            continue;
        }
        if seen_oids.insert(oid.to_string()) {
            range_oids.insert(oid.to_string());
            oids.push(oid.to_string());
        }
    }

    let has_excludes = !params.exclude_globs.is_empty();
    if oids.is_empty() && !has_excludes {
        return Ok(None);
    }

    let mut oid_to_paths: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    // Paths observed in any commit of the range or at `head` (used to decide
    // base-reused blob exposure when `exclude_globs` is non-empty).
    let mut range_head_paths: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();

    // Collect EVERY path every blob touches across EVERY commit in the range,
    // including intermediate renames/moves and transient additions/deletions.
    let commits = rev_list_commits(git_dir, extra_env, spec)?;
    for change in collect_diff_tree_changes(git_dir, extra_env, &commits)? {
        push_oid_path(&mut oid_to_paths, &change.old_oid, &change.path);
        push_oid_path(&mut oid_to_paths, &change.new_oid, &change.path);
        if has_excludes {
            push_oid_path(&mut range_head_paths, &change.old_oid, &change.path);
            push_oid_path(&mut range_head_paths, &change.new_oid, &change.path);
        }
    }

    // Full endpoint `ls-tree -r -z` walks and base-reuse reconciliation are
    // only required when exclude globs are active; on the default empty-globs
    // path every newly introduced blob in `range_oids` is already mapped by
    // `collect_diff_tree_changes`, keeping scanning O(changed) instead of
    // O(repo_files).
    if has_excludes {
        let head_tree = list_tree_blob_paths(git_dir, extra_env, params.head)?;
        let base_tree = if params.base.is_empty() || params.base == ZERO_OID {
            std::collections::HashMap::new()
        } else {
            list_tree_blob_paths(git_dir, extra_env, params.base)?
        };
        for (oid, head_paths) in &head_tree {
            for p in head_paths {
                push_oid_path(&mut oid_to_paths, oid, p);
                push_oid_path(&mut range_head_paths, oid, p);
            }
        }
        for (oid, base_paths) in &base_tree {
            for p in base_paths {
                push_oid_path(&mut oid_to_paths, oid, p);
            }
        }

        // Base-reuse detection: `rev-list --objects base..head` omits blobs
        // already reachable from `base`, even when an excluded blob is newly
        // exposed at a non-excluded path in an intermediate commit and moved
        // back before `head`. Scan a reused blob when it was excluded at `base`
        // AND any path across the range/head is non-excluded.
        let mut reused: Vec<String> = base_tree
            .keys()
            .chain(head_tree.keys())
            .filter(|oid| !range_oids.contains(*oid))
            .cloned()
            .collect();
        reused.sort();
        reused.dedup();
        for oid in reused {
            if seen_oids.contains(&oid) {
                continue;
            }
            let base_was_excluded = base_tree
                .get(&oid)
                .is_none_or(|base_paths| all_paths_excluded(base_paths, params.exclude_globs));
            let range_exposed = range_head_paths
                .get(&oid)
                .is_some_and(|paths| !all_paths_excluded(paths, params.exclude_globs));
            if base_was_excluded && range_exposed && seen_oids.insert(oid.clone()) {
                oids.push(oid);
            }
        }
    }

    if oids.is_empty() {
        return Ok(None);
    }
    let stdin = oids.join("\n");
    let checked = run_with_stdin(
        git_dir,
        extra_env,
        &["cat-file".into(), "--batch-check".into()],
        Some(stdin.as_bytes()),
    )?;
    if checked.code != 0 {
        return Err(format!(
            "git cat-file --batch-check failed: {}",
            checked.stderr_lossy()
        ));
    }
    // Size gate applies to every new blob; content scan skips a blob only
    // when EVERY path is non-empty and excluded.
    let mut scan_list: Vec<ScannedBlob> = Vec::new();
    for line in checked.stdout_lossy().split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || fields[1] != "blob" {
            continue;
        }
        let Ok(size) = fields[2].parse::<u64>() else {
            continue;
        };
        let oid = fields[0];
        let paths = oid_to_paths.get(oid).cloned().unwrap_or_default();
        let display_path = paths
            .iter()
            .find(|p| !p.is_empty() && !path_excluded(p, params.exclude_globs))
            .or_else(|| paths.iter().find(|p| !p.is_empty()))
            .cloned()
            .unwrap_or_default();
        if size > params.max_blob_bytes {
            let display = if display_path.is_empty() {
                oid.to_string()
            } else {
                display_path.clone()
            };
            return Ok(Some(reject(
                "blob_too_large",
                "max-blob-bytes",
                format!(
                    "blob {display} is {size} bytes which exceeds max_blob_bytes={}; \
                     upload large binaries via POST /api/v1/repos/{{owner}}/{{repo}}/artifacts",
                    params.max_blob_bytes
                ),
                vec![display_path],
            )));
        }
        if all_paths_excluded(&paths, params.exclude_globs) {
            continue;
        }
        scan_list.push((oid.to_string(), display_path, size));
    }
    if scan_list.is_empty() {
        return Ok(None);
    }
    scan_blob_contents(params, &scan_list, rules)
}

/// Stream raw blob bytes through `git cat-file --batch` (bounded by
/// `max_scan_bytes`, fail closed) so secrets added in transient commits or
/// hidden inside binary blobs are caught before quarantine migration.
fn scan_blob_contents(
    params: &QuarantineScanParams<'_>,
    blobs: &[ScannedBlob],
    rules: &[CompiledCustomRule],
) -> Result<Option<QuarantineFinding>, String> {
    let mut full: Vec<String> = Vec::with_capacity(4);
    if !params.git_dir.is_empty() {
        full.push("--git-dir".to_string());
        full.push(params.git_dir.to_string());
    }
    full.push("cat-file".to_string());
    full.push("--batch".to_string());
    let mut cmd = Command::new("git");
    cmd.args(&full);
    apply_env(&mut cmd, params.extra_env);
    cmd.stdin(Stdio::piped());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    let mut child = ChildReaper::new(
        cmd.spawn()
            .map_err(|e| format!("failed to spawn git cat-file --batch: {e}"))?,
    );

    let input = {
        let mut s = String::new();
        for (oid, _, _) in blobs {
            s.push_str(oid);
            s.push('\n');
        }
        s
    };
    let writer = child.child_mut().stdin.take().map(|mut stdin| {
        std::thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        })
    });
    let stdout = child
        .child_mut()
        .stdout
        .take()
        .ok_or_else(|| "git cat-file --batch stdout unavailable".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut total_scanned: u64 = 0;
    let mut header = String::new();
    for (expected_oid, path, expected_size) in blobs {
        header.clear();
        let n = reader
            .read_line(&mut header)
            .map_err(|e| format!("read cat-file header: {e}"))?;
        if n == 0 {
            return Err("git cat-file --batch ended early".to_string());
        }
        let fields: Vec<&str> = header.split_whitespace().collect();
        if fields.len() < 3 || fields[0] != expected_oid || fields[1] != "blob" {
            return Err(format!(
                "unexpected cat-file --batch header for {expected_oid}: {header:?}"
            ));
        }
        let size = fields[2]
            .parse::<u64>()
            .map_err(|_| format!("invalid blob size in cat-file header: {header:?}"))?;
        if *expected_size != size {
            return Err(format!(
                "blob size changed during quarantine scan for {expected_oid}"
            ));
        }
        if total_scanned.saturating_add(size) > params.max_scan_bytes {
            return Ok(Some(reject(
                "scan_budget_exceeded",
                "max-scan-bytes",
                format!(
                    "blob content stream exceeded max_scan_bytes={}; \
                     aborting fail-closed (no silent truncation)",
                    params.max_scan_bytes
                ),
                vec![path.clone()],
            )));
        }
        let mut data = vec![0u8; size as usize];
        reader
            .read_exact(&mut data)
            .map_err(|e| format!("read blob {expected_oid}: {e}"))?;
        let mut nl = [0u8; 1];
        reader
            .read_exact(&mut nl)
            .map_err(|e| format!("read blob {expected_oid} terminator: {e}"))?;
        if nl[0] != b'\n' {
            return Err(format!(
                "malformed cat-file --batch terminator for {expected_oid}"
            ));
        }
        total_scanned = total_scanned.saturating_add(size);
        let text = String::from_utf8_lossy(&data);
        let display_path = if path.is_empty() {
            expected_oid.as_str()
        } else {
            path.as_str()
        };
        if let Some(rule_id) = secret_rule_id(&text, params.privacy_literals) {
            return Ok(Some(reject(
                "privacy_violation",
                rule_id,
                format!("blob content matched secret/privacy rule {rule_id} in {display_path}"),
                vec![path.clone()],
            )));
        }
        for rule in rules {
            if rule.matches(&text) {
                return Ok(Some(reject(
                    "custom_rule",
                    &rule.rule.id,
                    format!(
                        "blob content matched custom scan rule {} in {display_path}",
                        rule.rule.id
                    ),
                    vec![path.clone()],
                )));
            }
        }
        if let Some(pointer) = crate::lfs::parse_lfs_pointer(&data) {
            if let Some(finding) =
                scan_lfs_pointer_object(params, &pointer, path, rules, &mut total_scanned)?
            {
                return Ok(Some(finding));
            }
        } else if crate::lfs::looks_like_lfs_pointer(&data) {
            return Ok(Some(reject(
                "malformed_lfs_pointer",
                "lfs-quarantine",
                format!("malformed Git LFS pointer in {display_path}"),
                vec![path.clone()],
            )));
        }
    }
    if let Some(handle) = writer {
        let _ = handle.join();
    }
    let mut child = child.into_child();
    let status = child
        .wait()
        .map_err(|e| format!("git cat-file wait: {e}"))?;
    if !status.success() {
        return Err("git cat-file --batch failed while scanning blobs".to_string());
    }
    Ok(None)
}

/// One regular tracked blob entry returned for zero-checkout ODB scanning.
#[derive(Debug, Clone)]
pub struct TreeBlobEntry {
    pub path: Vec<u8>,
    pub oid: String,
    pub size: Option<u64>,
}

/// Content-addressed per-blob scan outcome (path-independent).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlobScanVerdict {
    Clean {},
    Binary {},
    Oversized {},
    Matched { code: &'static str, rule_id: String },
}

/// One regular-file change between two Git trees for incremental Merkle scan
/// updates (`old_oid` / `new_oid` are `Some` strictly for regular `100644`/`100755` blobs).
#[derive(Debug, Clone)]
pub struct TreeDiffBlobChange {
    pub path: Vec<u8>,
    pub old_oid: Option<String>,
    pub new_oid: Option<String>,
}

/// Aggregated result from [`scan_blobs_batch_parallel`].
pub struct BatchBlobScanResult {
    pub verdicts: Vec<(String, BlobScanVerdict, u64)>,
    pub scanned_bytes: u64,
    pub budget_truncated: bool,
}

/// Diff two Git trees for incremental Merkle scan updates. Returns `Ok(None)`
/// when the change count exceeds `max_changes` so the caller falls back to a
/// full `ls-tree` scan. Pure chmod changes (`100644 <-> 100755`, same OID) and
/// non-regular transitions (e.g. symlink->symlink) are omitted.
pub fn diff_tree_scan_changes(
    git_dir: &str,
    old_tree: &str,
    new_tree: &str,
    max_changes: usize,
) -> Result<Option<Vec<TreeDiffBlobChange>>, String> {
    validate_git_rev_arg(old_tree)?;
    validate_git_rev_arg(new_tree)?;
    let raw = [
        "diff-tree",
        "-r",
        "-z",
        "--raw",
        "--no-abbrev",
        "--no-renames",
        "--end-of-options",
        old_tree,
        new_tree,
    ];
    let args: Vec<String> = raw.iter().map(|s| (*s).into()).collect();
    let out = run(git_dir, &[], &args)?;
    if out.code != 0 {
        return Err(out.stderr_lossy().trim().to_string());
    }
    let reg = |m: &str, oid: &str| matches!(m, "100644" | "100755") && oid != ZERO_OID;
    let mut changes = Vec::new();
    let mut parts = out.stdout.split(|&b| b == 0);
    while let (Some(meta), Some(path)) = (parts.next(), parts.next()) {
        if meta.is_empty() {
            continue;
        }
        let rest = std::str::from_utf8(meta)
            .ok()
            .and_then(|s| s.strip_prefix(':'))
            .ok_or("bad diff-tree")?;
        let f: Vec<&str> = rest.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let old_oid = reg(f[0], f[2]).then(|| f[2].into());
        let new_oid = reg(f[1], f[3]).then(|| f[3].into());
        if old_oid == new_oid {
            continue;
        }
        if changes.len() >= max_changes {
            return Ok(None);
        }
        changes.push(TreeDiffBlobChange {
            path: path.to_vec(),
            old_oid,
            new_oid,
        });
    }
    Ok(Some(changes))
}

/// List regular blobs (`100644`/`100755`) for either full-tree (`base = None`,
/// `ls-tree -r -l -z`) or delta (`base = Some(mb)`, `diff-tree` via [`diff_tree_scan_changes`]).
pub fn list_scan_blobs(
    git_dir: &str,
    base: Option<&str>,
    rev: &str,
) -> Result<Vec<TreeBlobEntry>, String> {
    if let Some(b) = base {
        let changes = diff_tree_scan_changes(git_dir, b, rev, usize::MAX)?.unwrap_or_default();
        return Ok(changes
            .into_iter()
            .filter_map(|c| {
                c.new_oid.map(|oid| TreeBlobEntry {
                    path: c.path,
                    oid,
                    size: None,
                })
            })
            .collect());
    }
    validate_git_rev_arg(rev)?;
    let args: Vec<String> = ["ls-tree", "-r", "-l", "-z", "--end-of-options", rev]
        .iter()
        .map(|s| (*s).into())
        .collect();
    let out = run(git_dir, &[], &args)?;
    if out.code != 0 {
        return Err(out.stderr_lossy().trim().to_string());
    }
    let mut entries = Vec::new();
    for rec in out.stdout.split(|&b| b == 0).filter(|r| !r.is_empty()) {
        let tab = rec.iter().position(|&b| b == b'\t').ok_or("bad ls-tree")?;
        let mut p = std::str::from_utf8(&rec[..tab])
            .map_err(|_| "non-utf8 ls-tree")?
            .split_whitespace();
        let (Some(m), Some(k), Some(oid), Some(sz)) = (p.next(), p.next(), p.next(), p.next())
        else {
            return Err("truncated ls-tree".into());
        };
        if matches!(m, "100644" | "100755") && k == "blob" {
            let size = sz.parse().map_err(|_| format!("bad blob size {sz:?}"))?;
            entries.push(TreeBlobEntry {
                path: rec[tab + 1..].to_vec(),
                oid: oid.into(),
                size: Some(size),
            });
        }
    }
    Ok(entries)
}

fn scan_blob_shard(
    git_dir: &str,
    req: &graft_core::wire::ScanTreeRequest,
    rules: &[CompiledCustomRule],
    oids: &[String],
    total_bytes: &std::sync::atomic::AtomicU64,
    truncated: &std::sync::atomic::AtomicBool,
) -> Result<Vec<(String, BlobScanVerdict, u64)>, String> {
    use std::sync::atomic::Ordering;
    let ioe = |e: std::io::Error| format!("cat-file: {e}");
    let deadline = std::time::Instant::now() + Duration::from_secs(120);
    let mut child = ChildReaper::new(spawn_git_piped(git_dir, &[], &["cat-file", "--batch"])?);
    let input = oids.join("\n") + "\n";
    let writer = child.child_mut().stdin.take().map(|mut s| {
        std::thread::spawn(move || {
            let _ = s.write_all(input.as_bytes());
        })
    });
    let mut reader = BufReader::with_capacity(
        256 * 1024,
        child.child_mut().stdout.take().ok_or("cat-file stdout")?,
    );
    let skip_bin = matches!(
        req.req.binary_mode,
        graft_core::wire::TreeScanBinaryMode::SkipBinary {}
    );
    let mut hdr = String::new();
    let mut buf = Vec::new();
    let mut out = Vec::with_capacity(oids.len());
    let mut early = false;
    for oid in oids {
        if truncated.load(Ordering::Acquire) || std::time::Instant::now() >= deadline {
            truncated.store(true, Ordering::Release);
            early = true;
            break;
        }
        hdr.clear();
        if reader.read_line(&mut hdr).map_err(ioe)? == 0 {
            return Err("cat-file ended early".into());
        }
        let mut f = hdr.split_whitespace();
        let size: u64 = match (f.next(), f.next(), f.next()) {
            (Some(got), Some("blob"), Some(sz)) if got == oid => sz.parse().ok(),
            _ => None,
        }
        .ok_or_else(|| format!("bad cat-file header: {hdr:?}"))?;
        let prev = total_bytes.fetch_add(size, Ordering::AcqRel);
        if req.max_scan_bytes > 0 && prev.saturating_add(size) > req.max_scan_bytes {
            total_bytes.fetch_sub(size, Ordering::AcqRel);
            truncated.store(true, Ordering::Release);
            early = true;
            break;
        }
        let need = size.saturating_add(1);
        if req.req.max_blob_bytes > 0 && size > req.req.max_blob_bytes {
            if std::io::copy(&mut reader.by_ref().take(need), &mut std::io::sink()).map_err(ioe)?
                != need
            {
                return Err("cat-file truncated oversized".into());
            }
            out.push((oid.clone(), BlobScanVerdict::Oversized {}, size));
            continue;
        }
        buf.resize(need as usize, 0);
        reader.read_exact(&mut buf).map_err(ioe)?;
        if buf.pop() != Some(b'\n') {
            return Err("cat-file missing newline".into());
        }
        let verdict = if skip_bin && buf[..buf.len().min(8192)].contains(&0) {
            BlobScanVerdict::Binary {}
        } else {
            let text = String::from_utf8_lossy(&buf);
            if let Some(id) = secret_rule_id(&text, &req.privacy_literals) {
                BlobScanVerdict::Matched {
                    code: "privacy_violation",
                    rule_id: id.into(),
                }
            } else if let Some(r) = rules.iter().find(|r| r.matches(&text)) {
                BlobScanVerdict::Matched {
                    code: "custom_rule",
                    rule_id: r.rule.id.clone(),
                }
            } else {
                BlobScanVerdict::Clean {}
            }
        };
        out.push((oid.clone(), verdict, size));
    }
    let ok = if early {
        drop((reader, child));
        true
    } else {
        child.into_child().wait().map_err(ioe)?.success()
    };
    writer.map(std::thread::JoinHandle::join);
    ok.then_some(out).ok_or_else(|| "cat-file failed".into())
}

/// Stream unique cache-missed blob OIDs directly from the bare ODB in parallel
/// `git cat-file --batch` workers without creating any working tree.
pub fn scan_blobs_batch_parallel(
    git_dir: &str,
    req: &graft_core::wire::ScanTreeRequest,
    rules: &[CompiledCustomRule],
    oids: &[String],
) -> Result<BatchBlobScanResult, String> {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    let (total_bytes, truncated) = (AtomicU64::new(0), AtomicBool::new(false));
    let workers = if oids.len() < 64 {
        1
    } else {
        std::thread::available_parallelism()
            .map_or(4, usize::from)
            .min(8)
    };
    let mut verdicts = Vec::with_capacity(oids.len());
    std::thread::scope(|s| -> Result<(), String> {
        let chunk = oids.len().max(1).div_ceil(workers);
        let hs: Vec<_> = oids
            .chunks(chunk)
            .map(|p| s.spawn(|| scan_blob_shard(git_dir, req, rules, p, &total_bytes, &truncated)))
            .collect();
        for h in hs {
            verdicts.extend(h.join().map_err(|_| "blob scan worker panicked")??);
        }
        Ok(())
    })?;
    Ok(BatchBlobScanResult {
        verdicts,
        scanned_bytes: total_bytes.load(Ordering::Acquire),
        budget_truncated: truncated.load(Ordering::Acquire),
    })
}

/// Derive `<data>/dp-lfs/<owner>/<repo>` from the canonical bare repo layout
/// `<data>/dp-repos/<owner>/<repo>/repo.git`.
fn lfs_repo_root_for_git_dir(git_dir: &str) -> Option<PathBuf> {
    let git_dir = Path::new(git_dir);
    if git_dir.file_name()? != "repo.git" {
        return None;
    }
    let repo_dir = git_dir.parent()?;
    let repo = repo_dir.file_name()?.to_str()?;
    let owner_dir = repo_dir.parent()?;
    let owner = owner_dir.file_name()?.to_str()?;
    let dp_repos = owner_dir.parent()?;
    if dp_repos.file_name()? != "dp-repos" {
        return None;
    }
    let data_dir = dp_repos.parent()?;
    crate::lfs::lfs_repo_dir(data_dir, owner, repo)
}

/// Dereference a pushed Git LFS pointer against the repo's LFS object store
/// and apply the same size/budget/secret/custom-rule scan as inline blobs.
/// Missing, mismatched, or corrupted objects fail closed.
fn scan_lfs_pointer_object(
    params: &QuarantineScanParams<'_>,
    pointer: &crate::lfs::LfsPointer,
    pointer_path: &str,
    rules: &[CompiledCustomRule],
    total_scanned: &mut u64,
) -> Result<Option<QuarantineFinding>, String> {
    let display = if pointer_path.is_empty() {
        pointer.oid.as_str()
    } else {
        pointer_path
    };
    let fail =
        |code: &str, rule: &str, summary: String| -> Result<Option<QuarantineFinding>, String> {
            Ok(Some(reject(
                code,
                rule,
                summary,
                vec![pointer_path.to_string()],
            )))
        };
    let Some(root) = lfs_repo_root_for_git_dir(params.git_dir) else {
        return fail(
            "lfs_object_missing",
            "lfs-quarantine",
            format!(
                "LFS pointer {display} references oid {} without an LFS store",
                pointer.oid
            ),
        );
    };
    let Some(obj_path) = crate::lfs::lfs_object_path_in(&root, &pointer.oid) else {
        return fail(
            "lfs_object_missing",
            "lfs-quarantine",
            format!(
                "LFS pointer {display} references invalid oid {}",
                pointer.oid
            ),
        );
    };
    let Ok(meta) = fs::symlink_metadata(&obj_path) else {
        return fail(
            "lfs_object_missing",
            "lfs-quarantine",
            format!(
                "LFS object {} referenced by {display} is missing",
                pointer.oid
            ),
        );
    };
    if !meta.file_type().is_file() {
        return fail(
            "lfs_object_missing",
            "lfs-quarantine",
            format!(
                "LFS object {} referenced by {display} is not a regular file",
                pointer.oid
            ),
        );
    }
    let actual = meta.len();
    if actual != pointer.size {
        return fail(
            "lfs_object_size_mismatch",
            "lfs-quarantine",
            format!(
                "LFS object {} size mismatch for {display}: pointer declares {} bytes, stored object is {actual} bytes",
                pointer.oid, pointer.size
            ),
        );
    }
    if actual > params.max_blob_bytes {
        return fail(
            "blob_too_large",
            "max-blob-bytes",
            format!(
                "LFS object {} referenced by {display} is {actual} bytes which exceeds max_blob_bytes={}",
                pointer.oid, params.max_blob_bytes
            ),
        );
    }
    if total_scanned.saturating_add(actual) > params.max_scan_bytes {
        return fail(
            "scan_budget_exceeded",
            "max-scan-bytes",
            format!(
                "LFS object {} referenced by {display} exceeds max_scan_bytes={}; aborting fail-closed",
                pointer.oid, params.max_scan_bytes
            ),
        );
    }
    let data = fs::read(&obj_path).map_err(|e| format!("read LFS object {}: {e}", pointer.oid))?;
    if data.len() as u64 != actual {
        return fail(
            "lfs_object_size_mismatch",
            "lfs-quarantine",
            format!(
                "LFS object {} changed size while reading for {display}",
                pointer.oid
            ),
        );
    }
    *total_scanned = total_scanned.saturating_add(data.len() as u64);
    if hex_encode(&Sha256::digest(&data)) != pointer.oid {
        return fail(
            "lfs_object_digest_mismatch",
            "lfs-quarantine",
            format!(
                "LFS object {} storage digest mismatch while scanning {display}",
                pointer.oid
            ),
        );
    }
    let text = String::from_utf8_lossy(&data);
    if let Some(rule_id) = secret_rule_id(&text, params.privacy_literals) {
        return fail(
            "privacy_violation",
            rule_id,
            format!("LFS object content matched secret/privacy rule {rule_id} in {display}"),
        );
    }
    for rule in rules {
        if rule.matches(&text) {
            return fail(
                "custom_rule",
                &rule.rule.id,
                format!(
                    "LFS object content matched custom scan rule {} in {display}",
                    rule.rule.id
                ),
            );
        }
    }
    Ok(None)
}

fn scan_diff_stream(
    params: &QuarantineScanParams<'_>,
    rules: &[CompiledCustomRule],
) -> Result<Option<QuarantineFinding>, String> {
    let base_rev = if params.base.is_empty() || params.base == ZERO_OID {
        EMPTY_TREE_OID
    } else {
        params.base
    };
    let args = vec![
        "-c".to_string(),
        "core.quotePath=false".to_string(),
        "diff".to_string(),
        "-U0".to_string(),
        "--no-color".to_string(),
        "--end-of-options".to_string(),
        base_rev.to_string(),
        params.head.to_string(),
    ];
    let mut child = spawn_piped(params.git_dir, params.extra_env, &args)?;
    let stdout = child.stdout.take().ok_or("git diff stdout unavailable")?;
    let mut reader = BufReader::new(stdout);
    let mut buf: Vec<u8> = Vec::new();
    let mut total: u64 = 0;
    let mut scanner = UnifiedDiffScanner::new();
    loop {
        buf.clear();
        let n = reader
            .read_until(b'\n', &mut buf)
            .map_err(|e| format!("read git diff: {e}"))?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > params.max_scan_bytes {
            let cur_file = scanner.current_file().to_string();
            kill_wait(child);
            return Ok(Some(reject(
                "scan_budget_exceeded",
                "max-scan-bytes",
                format!(
                    "diff stream exceeded max_scan_bytes={}; \
                     aborting fail-closed (no silent truncation)",
                    params.max_scan_bytes
                ),
                vec![cur_file],
            )));
        }
        let line = String::from_utf8_lossy(&buf);
        let Some(added) = scanner.feed(&line) else {
            continue;
        };
        let cur_file = scanner.current_file().to_string();
        if !cur_file.is_empty() && path_excluded(&cur_file, params.exclude_globs) {
            continue;
        }
        if let Some(rule_id) = secret_rule_id(added, params.privacy_literals) {
            kill_wait(child);
            return Ok(Some(reject(
                "privacy_violation",
                rule_id,
                format!("added content matched secret/privacy rule {rule_id} in {cur_file}"),
                vec![cur_file],
            )));
        }
        for rule in rules {
            if rule.matches(added) {
                kill_wait(child);
                return Ok(Some(reject(
                    "custom_rule",
                    &rule.rule.id,
                    format!(
                        "added content matched custom scan rule {} in {cur_file}",
                        rule.rule.id
                    ),
                    vec![cur_file],
                )));
            }
        }
    }
    let status = child.wait().map_err(|e| format!("git diff wait: {e}"))?;
    if !status.success() {
        return Err("git diff failed while scanning".to_string());
    }
    Ok(None)
}

/// Maximum bytes loaded by [`read_blob`] (used for policy overlays and small
/// metadata files) so committing a giant `.graft/policy.json` cannot OOM the
/// daemon.
const MAX_READ_BLOB_BYTES: usize = 4 << 20;

/// Read a blob at `rev:path` as text (capped at 4 MiB).
pub fn read_blob(
    git_dir: &str,
    extra_env: &[String],
    rev: &str,
    path: &str,
) -> Result<(String, bool), String> {
    if rev.is_empty() {
        return Err("revision must not be empty".to_string());
    }
    validate_git_rev_arg(rev)?;
    let spec = format!("{rev}:{path}");
    match run_capped(
        git_dir,
        extra_env,
        &["cat-file".into(), "-p".into(), spec],
        MAX_READ_BLOB_BYTES,
    ) {
        Ok(capped) if capped.truncated => Err(format!(
            "blob {path} exceeded {MAX_READ_BLOB_BYTES} byte limit"
        )),
        Ok(capped) => Ok((String::from_utf8_lossy(&capped.data).into_owned(), true)),
        Err(_) => Ok((String::new(), false)),
    }
}

fn spawn_git_piped(
    git_dir: &str,
    extra_env: &[String],
    args: &[&str],
) -> Result<std::process::Child, String> {
    use std::process::Stdio;
    let mut cmd = Command::new("git");
    cmd.args(["--git-dir", git_dir])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    apply_env(&mut cmd, extra_env);
    if extra_env.is_empty() && !git_dir.is_empty() {
        apply_isolated_git_env(&mut cmd, extra_env);
    }
    cmd.spawn()
        .map_err(|e| format!("spawn git {:?}: {e}", args))
}

fn cat_file_batch_raw(
    git_dir: &str,
    extra_env: &[String],
    specs: &[String],
    max_bytes: Option<u64>,
) -> Result<Vec<Option<Vec<u8>>>, String> {
    use std::io::{BufRead, BufReader, Read, Write};
    if specs.is_empty() {
        return Ok(Vec::new());
    }
    let mut results = vec![None; specs.len()];
    let mut child = spawn_git_piped(git_dir, extra_env, &["cat-file", "--batch"])?;
    let mut stdin = child.stdin.take().ok_or("missing cat-file stdin")?;
    let stdout = child.stdout.take().ok_or("missing cat-file stdout")?;
    let read_res: Result<(), String> = std::thread::scope(|scope| {
        let writer = scope.spawn(move || {
            for spec in specs {
                if stdin.write_all(spec.as_bytes()).is_err() || stdin.write_all(b"\n").is_err() {
                    break;
                }
            }
            drop(stdin);
        });
        let r = (|| -> Result<(), String> {
            let mut reader = BufReader::new(stdout);
            let mut header = String::new();
            for slot in &mut results {
                header.clear();
                if reader
                    .read_line(&mut header)
                    .map_err(|e| format!("cat-file header: {e}"))?
                    == 0
                {
                    return Err("cat-file --batch truncated header".to_string());
                }
                let parts: Vec<&str> = header.split_whitespace().collect();
                if parts.len() != 3 || !is_hex_oid(parts[0]) {
                    continue;
                }
                let size: u64 = parts[2]
                    .parse()
                    .map_err(|_| format!("invalid cat-file size: {header:?}"))?;
                let within_cap = max_bytes.is_none_or(|cap| size <= cap);
                if parts[1] == "blob" && within_cap {
                    let mut data = vec![0u8; size as usize + 1];
                    reader
                        .read_exact(&mut data)
                        .map_err(|e| format!("cat-file payload: {e}"))?;
                    data.pop();
                    *slot = Some(data);
                } else {
                    let skipped =
                        std::io::copy(&mut (&mut reader).take(size + 1), &mut std::io::sink())
                            .map_err(|e| format!("cat-file skip: {e}"))?;
                    if skipped != size + 1 {
                        return Err("cat-file --batch truncated skip".to_string());
                    }
                }
            }
            Ok(())
        })();
        let _ = writer.join();
        r
    });
    if read_res.is_err() {
        kill_wait(child);
        return read_res.map(|()| results);
    }
    let _ = child.wait();
    Ok(results)
}

/// Batch-read many `rev:path` blobs through one `git cat-file --batch` call.
/// Blobs exceeding `effective_cap` (or non-blobs / missing objects) are skipped
/// without allocating their payloads and returned as `(String::new(), false)`.
pub fn batch_read_blobs(
    git_dir: &str,
    extra_env: &[String],
    items: &[(String, String)],
    max_bytes: usize,
) -> Result<Vec<(String, bool)>, String> {
    if items.is_empty() {
        return Ok(Vec::new());
    }
    let cap = if max_bytes == 0 {
        MAX_READ_BLOB_BYTES
    } else {
        max_bytes.min(MAX_READ_BLOB_BYTES)
    };
    let mut results = vec![(String::new(), false); items.len()];
    let mut indices = Vec::with_capacity(items.len());
    let mut specs = Vec::with_capacity(items.len());
    for (idx, (rev, path)) in items.iter().enumerate() {
        if rev.is_empty()
            || validate_git_rev_arg(rev).is_err()
            || rev.contains('\0')
            || path.contains('\0')
        {
            continue;
        }
        if rev.contains(['\n', '\r']) || path.contains(['\n', '\r']) {
            if let Ok((c, true)) = read_blob(git_dir, extra_env, rev, path)
                && c.len() <= cap
            {
                results[idx] = (c, true);
            }
            continue;
        }
        indices.push(idx);
        specs.push(format!("{rev}:{path}"));
    }
    for (slot, raw) in indices.into_iter().zip(cat_file_batch_raw(
        git_dir,
        extra_env,
        &specs,
        Some(cap as u64),
    )?) {
        if let Some(bytes) = raw {
            results[slot] = (String::from_utf8_lossy(&bytes).into_owned(), true);
        }
    }
    Ok(results)
}

/// Read raw blob bytes by object OID.
pub fn read_blob_by_oid(git_dir: &str, oid: &str) -> Result<Vec<u8>, String> {
    let out = run(
        git_dir,
        &[],
        &["cat-file".into(), "blob".into(), oid.into()],
    )?;
    if out.code != 0 {
        return Err(format!(
            "git cat-file blob {oid} failed: {}",
            out.stderr_lossy()
        ));
    }
    Ok(out.stdout)
}

/// Read raw blob bytes for many OIDs in a single `git cat-file --batch` call.
/// Non-hex, missing, or non-blob OIDs yield `None` in their output slot.
pub fn read_blobs_by_oids(git_dir: &str, oids: &[&str]) -> Result<Vec<Option<Vec<u8>>>, String> {
    if oids.is_empty() {
        return Ok(Vec::new());
    }
    let mut results: Vec<Option<Vec<u8>>> = vec![None; oids.len()];
    let mut indices = Vec::with_capacity(oids.len());
    let mut specs = Vec::with_capacity(oids.len());
    for (idx, &oid) in oids.iter().enumerate() {
        if is_hex_oid(oid) {
            indices.push(idx);
            specs.push(oid.to_string());
        }
    }
    for (slot, raw) in indices
        .into_iter()
        .zip(cat_file_batch_raw(git_dir, &[], &specs, None)?)
    {
        results[slot] = raw;
    }
    Ok(results)
}

/// Write raw bytes as a blob (no ref update).
pub fn hash_object(git_dir: &str, data: &[u8]) -> Result<String, String> {
    let out = run_with_stdin(
        git_dir,
        &[],
        &["hash-object".into(), "-w".into(), "--stdin".into()],
        Some(data),
    )?;
    if out.code != 0 {
        return Err(format!("git hash-object failed: {}", out.stderr_lossy()));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

/// Write raw bytes as a Git blob and create `ref_name` only if it does not
/// already exist (compare-and-swap against the zero OID). An existing ref is
/// never clobbered.
pub fn write_blob_ref_create_only(
    git_dir: &str,
    ref_name: &str,
    data: &[u8],
) -> Result<String, String> {
    let blob_oid = hash_object(git_dir, data)?;
    update_ref(git_dir, ref_name, &blob_oid, ZERO_OID)?;
    Ok(blob_oid)
}

// ---------------------------------------------------------------------------
// Merge trees
// ---------------------------------------------------------------------------

/// Run 1..N zero-worktree ORT merges via one `git merge-tree --stdin`.
pub fn batch_merge_tree(
    git_dir: &str,
    extra_env: &[String],
    jobs: &[MergeTreeJob],
) -> Result<Vec<MergeTreeResult>, String> {
    if jobs.is_empty() {
        return Ok(Vec::new());
    }
    if jobs.len() >= 8 {
        let workers = (jobs.len() / 4).clamp(2, 8);
        let chunk_size = jobs.len().div_ceil(workers);
        let chunks: Vec<&[MergeTreeJob]> = jobs.chunks(chunk_size).collect();
        let partials: Vec<Result<Vec<MergeTreeResult>, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunks
                .into_iter()
                .map(|chunk| scope.spawn(move || batch_merge_tree_chunk(git_dir, extra_env, chunk)))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err("merge-tree worker panicked".to_string()))
                })
                .collect()
        });
        let mut results = Vec::with_capacity(jobs.len());
        for part in partials {
            results.extend(part?);
        }
        return Ok(results);
    }
    batch_merge_tree_chunk(git_dir, extra_env, jobs)
}

fn batch_merge_tree_chunk(
    git_dir: &str,
    extra_env: &[String],
    jobs: &[MergeTreeJob],
) -> Result<Vec<MergeTreeResult>, String> {
    let mut stdin = String::new();
    for j in jobs {
        if !j.merge_base.is_empty() {
            stdin.push_str(&format!("{} -- {} {}\n", j.merge_base, j.tree_a, j.tree_b));
        } else {
            stdin.push_str(&format!("{} {}\n", j.tree_a, j.tree_b));
        }
    }
    let out = run_with_stdin(
        git_dir,
        extra_env,
        &[
            "merge-tree".into(),
            "--write-tree".into(),
            "--name-only".into(),
            "--no-messages".into(),
            "--stdin".into(),
        ],
        Some(stdin.as_bytes()),
    )?;

    if out.code != 0 {
        if jobs.len() > 1 {
            let mut results = Vec::with_capacity(jobs.len());
            for j in jobs {
                match merge_tree_single(git_dir, extra_env, j) {
                    Ok(r) => results.push(r),
                    Err(e) => results.push(MergeTreeResult {
                        clean: false,
                        tree_oid: String::new(),
                        conflict_paths: Vec::new(),
                        error: e,
                        auto_resolved_paths: Vec::new(),
                    }),
                }
            }
            return Ok(results);
        }
        return Err(format!(
            "git merge-tree --stdin failed: {}",
            out.stderr_lossy()
        ));
    }
    let mut results = parse_merge_tree_batch_output(&out.stdout, jobs.len())?;
    for (job, result) in jobs.iter().zip(results.iter_mut()) {
        apply_job_resolutions(git_dir, extra_env, job, result);
    }
    Ok(results)
}

/// Single merge-tree invocation. Exit 0 = clean, exit 1 = conflicts.
pub fn merge_tree_single(
    git_dir: &str,
    extra_env: &[String],
    job: &MergeTreeJob,
) -> Result<MergeTreeResult, String> {
    let mut args = vec![
        "merge-tree".to_string(),
        "--write-tree".to_string(),
        "--name-only".to_string(),
        "--no-messages".to_string(),
    ];
    if !job.merge_base.is_empty() {
        args.push(format!("--merge-base={}", job.merge_base));
    }
    args.push(job.tree_a.clone());
    args.push(job.tree_b.clone());
    let out = run(git_dir, extra_env, &args)?;
    if out.code != 0 && out.code != 1 {
        return Err(format!(
            "git merge-tree failed (exit {}): {}",
            out.code,
            out.stderr_lossy()
        ));
    }
    let text = out.stdout_lossy();
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.is_empty() || lines[0].trim().is_empty() {
        return Err("git merge-tree empty output".to_string());
    }
    let mut res = MergeTreeResult {
        clean: out.code == 0,
        tree_oid: lines[0].trim().to_string(),
        conflict_paths: Vec::new(),
        error: String::new(),
        auto_resolved_paths: Vec::new(),
    };
    if out.code == 1 {
        for l in &lines[1..] {
            let l = l.trim();
            if !l.is_empty() {
                res.conflict_paths.push(l.to_string());
            }
        }
    }
    apply_job_resolutions(git_dir, extra_env, job, &mut res);
    Ok(res)
}

/// Parse NUL-delimited batch records terminated by `\0\0`.
pub fn parse_merge_tree_batch_output(
    raw: &[u8],
    expected: usize,
) -> Result<Vec<MergeTreeResult>, String> {
    let mut records: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i + 1 < raw.len() {
        if raw[i] == 0 && raw[i + 1] == 0 {
            records.push(&raw[start..i]);
            i += 2;
            start = i;
        } else {
            i += 1;
        }
    }
    if start < raw.len() {
        records.push(&raw[start..]);
    }

    let mut out = Vec::new();
    for rec in records {
        if rec.is_empty() {
            continue;
        }
        let fields: Vec<&[u8]> = rec.split(|b| *b == 0).collect();
        if fields.len() < 2 {
            continue;
        }
        let clean = fields[0] == b"1";
        let tree_oid = String::from_utf8_lossy(fields[1]).into_owned();
        let mut conflict_paths = Vec::new();
        for f in &fields[2..] {
            if !f.is_empty() {
                conflict_paths.push(String::from_utf8_lossy(f).into_owned());
            }
        }
        out.push(MergeTreeResult {
            clean,
            tree_oid,
            conflict_paths,
            error: String::new(),
            auto_resolved_paths: Vec::new(),
        });
    }
    if out.len() != expected {
        return Err(format!(
            "merge-tree batch count mismatch: got {} want {expected}",
            out.len()
        ));
    }
    Ok(out)
}

/// Interactive persistent `git merge-tree --stdin` session for sequential
/// speculative train chaining without per-slot fork overhead.
pub struct MergeTreeSession {
    child: Option<std::process::Child>,
    stdin: Option<std::io::BufWriter<std::process::ChildStdin>>,
    stdout: std::io::BufReader<std::process::ChildStdout>,
}

fn read_nul_field(
    r: &mut std::io::BufReader<std::process::ChildStdout>,
    buf: &mut Vec<u8>,
) -> Result<Vec<u8>, String> {
    use std::io::BufRead;
    buf.clear();
    let n = r
        .read_until(0, buf)
        .map_err(|e| format!("read git merge-tree --stdin: {e}"))?;
    if n == 0 || buf.last() != Some(&0) {
        return Err("git merge-tree --stdin closed unexpectedly".to_string());
    }
    buf.pop();
    Ok(std::mem::take(buf))
}

impl MergeTreeSession {
    pub fn spawn(git_dir: &str, extra_env: &[String]) -> Result<Self, String> {
        use std::io::{BufReader, BufWriter};
        let mut child = spawn_git_piped(
            git_dir,
            extra_env,
            &[
                "merge-tree",
                "--write-tree",
                "--name-only",
                "--no-messages",
                "--stdin",
            ],
        )?;
        let stdin = child.stdin.take().ok_or("missing merge-tree stdin")?;
        let stdout = child.stdout.take().ok_or("missing merge-tree stdout")?;
        Ok(Self {
            child: Some(child),
            stdin: Some(BufWriter::new(stdin)),
            stdout: BufReader::new(stdout),
        })
    }

    pub fn run_one(
        &mut self,
        merge_base: &str,
        tree_a: &str,
        tree_b: &str,
    ) -> Result<MergeTreeResult, String> {
        let res = self.run_one_inner(merge_base, tree_a, tree_b);
        if res.is_err() {
            self.stdin.take();
            if let Some(c) = self.child.take() {
                kill_wait(c);
            }
        }
        res
    }

    fn run_one_inner(
        &mut self,
        merge_base: &str,
        tree_a: &str,
        tree_b: &str,
    ) -> Result<MergeTreeResult, String> {
        use std::io::Write;

        let bad = |s: &str| s.bytes().any(|b| b <= b' ');
        if tree_a.is_empty() || tree_b.is_empty() || bad(merge_base) || bad(tree_a) || bad(tree_b) {
            return Err("invalid merge-tree session argument".to_string());
        }
        let stdin = self.stdin.as_mut().ok_or("merge-tree stdin closed")?;
        if merge_base.is_empty() {
            writeln!(stdin, "{tree_a} {tree_b}")
        } else {
            writeln!(stdin, "{merge_base} -- {tree_a} {tree_b}")
        }
        .and_then(|()| stdin.flush())
        .map_err(|e| format!("write git merge-tree --stdin: {e}"))?;

        let mut buf = Vec::new();
        let status = read_nul_field(&mut self.stdout, &mut buf)?;
        let tree_bytes = read_nul_field(&mut self.stdout, &mut buf)?;
        let mut conflict_paths = Vec::new();
        loop {
            let p = read_nul_field(&mut self.stdout, &mut buf)?;
            if p.is_empty() {
                break;
            }
            conflict_paths.push(String::from_utf8_lossy(&p).into_owned());
        }
        Ok(MergeTreeResult {
            clean: status == b"1",
            tree_oid: String::from_utf8_lossy(&tree_bytes).into_owned(),
            conflict_paths,
            error: String::new(),
            auto_resolved_paths: Vec::new(),
        })
    }
}

impl Drop for MergeTreeSession {
    fn drop(&mut self) {
        self.stdin.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.wait();
        }
    }
}

fn stage_blob(git_dir: &str, env: &[String], rev: &str, path: &str) -> Option<Vec<u8>> {
    if rev.is_empty() {
        return None;
    }
    let out = run(
        git_dir,
        env,
        &["cat-file".into(), "blob".into(), format!("{rev}:{path}")],
    )
    .ok()?;
    (out.code == 0).then_some(out.stdout)
}

fn resolve_content(
    git_dir: &str,
    env: &[String],
    job: &MergeTreeJob,
    path: &str,
    strategy: MechanicalStrategy,
) -> Result<Vec<u8>, String> {
    let base = stage_blob(git_dir, env, &job.merge_base, path);
    let ours = stage_blob(git_dir, env, &job.tree_a, path);
    let theirs = stage_blob(git_dir, env, &job.tree_b, path);
    let bytes = match strategy {
        MechanicalStrategy::SortedLinesUnion => {
            let b = String::from_utf8_lossy(base.as_deref().unwrap_or(&[]));
            let o = String::from_utf8_lossy(ours.as_deref().unwrap_or(&[]));
            let t = String::from_utf8_lossy(theirs.as_deref().unwrap_or(&[]));
            union_sorted_lines(&b, &o, &t)
                .map_err(|r| format!("{path}: {r}"))?
                .into_bytes()
        }
        MechanicalStrategy::TakeBase => base.ok_or_else(|| format!("{path}: missing base blob"))?,
        MechanicalStrategy::Regenerate => theirs
            .or(base)
            .ok_or_else(|| format!("{path}: missing incoming/base blob"))?,
    };
    Ok(bytes)
}

fn rebuild_verified_tree(
    git_dir: &str,
    env: &[String],
    job: &MergeTreeJob,
    conflict_tree: &str,
    resolutions: &[PathResolution],
) -> Result<(String, Vec<String>), String> {
    let mut want: std::collections::BTreeMap<String, (String, String)> =
        std::collections::BTreeMap::new();
    for r in resolutions {
        let mode_out = run(
            git_dir,
            env,
            &["ls-tree".into(), conflict_tree.into(), r.path.clone()],
        );
        let mode = match mode_out {
            Ok(o) if o.code == 0 => o
                .stdout_lossy()
                .split_whitespace()
                .next()
                .unwrap_or("100644")
                .to_string(),
            _ => "100644".to_string(),
        };
        if mode != "100644" && mode != "100755" {
            return Err(format!("{}: mode {mode} not regular", r.path));
        }
        let content = resolve_content(git_dir, env, job, &r.path, r.strategy)?;
        want.insert(r.path.clone(), (mode, hash_object(git_dir, &content)?));
    }

    let idx_path = Path::new(git_dir).join(format!(
        ".graft-resolve-{}-{}.idx",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut idx_env = env.to_vec();
    idx_env.push(format!("GIT_INDEX_FILE={}", idx_path.display()));
    let built: Result<String, String> = (|| {
        let read = run(
            git_dir,
            &idx_env,
            &["read-tree".into(), conflict_tree.into()],
        )?;
        if read.code != 0 {
            return Err(format!("read-tree: {}", read.stderr_lossy()));
        }
        let mut info = String::new();
        for (path, (mode, oid)) in &want {
            info.push_str(&format!("{mode} {oid}\t{path}\n"));
        }
        let upd = run_with_stdin(
            git_dir,
            &idx_env,
            &["update-index".into(), "--index-info".into()],
            Some(info.as_bytes()),
        )?;
        if upd.code != 0 {
            return Err(format!("update-index: {}", upd.stderr_lossy()));
        }
        let write = run(git_dir, &idx_env, &["write-tree".into()])?;
        if write.code != 0 {
            return Err(format!("write-tree: {}", write.stderr_lossy()));
        }
        Ok(write.stdout_lossy().trim().to_string())
    })();
    let _ = fs::remove_file(&idx_path);
    let new_tree = built?;
    if new_tree.is_empty() {
        return Err("empty tree OID".into());
    }

    let diff = must_run(
        git_dir,
        env,
        &[
            "diff-tree".into(),
            "-r".into(),
            "--name-only".into(),
            conflict_tree.into(),
            new_tree.clone(),
        ],
    )?;
    let mut changed: std::collections::BTreeSet<String> = diff
        .lines()
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    for path in want.keys() {
        changed.remove(path);
    }
    if !changed.is_empty() {
        return Err(format!(
            "unexpected paths changed: {}",
            changed.into_iter().collect::<Vec<_>>().join(", ")
        ));
    }
    for (path, (_mode, oid)) in &want {
        let got = must_run(
            git_dir,
            env,
            &["rev-parse".into(), format!("{new_tree}:{path}")],
        )?;
        if got.trim() != *oid {
            return Err(format!("{path}: verified blob mismatch"));
        }
    }
    let resolved = resolutions.iter().map(|r| r.path.clone()).collect();
    Ok((new_tree, resolved))
}

pub fn apply_job_resolutions(
    git_dir: &str,
    env: &[String],
    job: &MergeTreeJob,
    result: &mut MergeTreeResult,
) {
    if result.clean || job.resolutions.is_empty() || result.conflict_paths.is_empty() {
        return;
    }
    let declared: std::collections::BTreeMap<&str, MechanicalStrategy> = job
        .resolutions
        .iter()
        .map(|r| (r.path.as_str(), r.strategy))
        .collect();
    if !result
        .conflict_paths
        .iter()
        .all(|p| declared.contains_key(p.as_str()))
    {
        return;
    }
    match rebuild_verified_tree(git_dir, env, job, &result.tree_oid, &job.resolutions) {
        Ok((tree, paths)) => {
            result.clean = true;
            result.tree_oid = tree;
            result.conflict_paths.clear();
            result.auto_resolved_paths = paths;
            result.error.clear();
        }
        Err(reason) => result.error = format!("mechanical resolution refused: {reason}"),
    }
}

/// Parameters for [`commit_tree_with_parents`] (bundled to stay within the
/// clippy argument budget while supporting an optional second parent).
pub struct CommitTreeParams<'a> {
    pub git_dir: &'a str,
    pub tree_oid: &'a str,
    pub parent_oid: &'a str,
    pub second_parent_oid: &'a str,
    pub author_name: &'a str,
    pub author_email: &'a str,
    pub message: &'a str,
    pub extra_env: &'a [String],
}

/// Create a commit object from a tree with optional parent.
pub fn commit_tree(
    git_dir: &str,
    tree_oid: &str,
    parent_oid: &str,
    author_name: &str,
    author_email: &str,
    message: &str,
    extra_env: &[String],
) -> Result<String, String> {
    commit_tree_with_parents(&CommitTreeParams {
        git_dir,
        tree_oid,
        parent_oid,
        second_parent_oid: "",
        author_name,
        author_email,
        message,
        extra_env,
    })
}

/// Create a commit object with one or two parents.
///
/// When `second_parent_oid` is non-empty (and not the zero OID), the commit is
/// created with `-p <parent_oid> -p <second_parent_oid>`; otherwise it keeps
/// the exact single-parent `-p <parent_oid>` shape. An empty `parent_oid`
/// omits the first `-p` as well (root commit).
pub fn commit_tree_with_parents(p: &CommitTreeParams<'_>) -> Result<String, String> {
    let mut args = vec!["commit-tree".to_string(), p.tree_oid.to_string()];
    if !p.parent_oid.is_empty() && p.parent_oid != ZERO_OID {
        args.push("-p".to_string());
        args.push(p.parent_oid.to_string());
    }
    if !p.second_parent_oid.is_empty() && p.second_parent_oid != ZERO_OID {
        args.push("-p".to_string());
        args.push(p.second_parent_oid.to_string());
    }
    args.push("-m".to_string());
    args.push(p.message.to_string());
    let mut env = vec![
        format!("GIT_AUTHOR_NAME={}", p.author_name),
        format!("GIT_AUTHOR_EMAIL={}", p.author_email),
        format!("GIT_COMMITTER_NAME={}", p.author_name),
        format!("GIT_COMMITTER_EMAIL={}", p.author_email),
    ];
    env.extend(p.extra_env.iter().cloned());
    let out = must_run(p.git_dir, &env, &args)?;
    Ok(out.trim().to_string())
}

/// Return true when `ancestor` is an ancestor of (or equal to) `descendant`.
/// Uses `git merge-base --is-ancestor`, which exits 0 for a true ancestor.
pub fn is_ancestor(git_dir: &str, ancestor: &str, descendant: &str) -> Result<bool, String> {
    validate_git_rev_arg(ancestor)?;
    validate_git_rev_arg(descendant)?;
    let out = run(
        git_dir,
        &[],
        &[
            "merge-base".into(),
            "--is-ancestor".into(),
            "--end-of-options".into(),
            ancestor.into(),
            descendant.into(),
        ],
    )?;
    if out.code == 0 {
        return Ok(true);
    }
    if out.code == 1 {
        return Ok(false);
    }
    Err(out.stderr_lossy())
}

/// Fetch one remote branch into an internal staging ref without touching the
/// tracked local branch. The force prefix is confined to the dedicated
/// `refs/graft/peer-heads/...` staging namespace (never `refs/heads/<branch>`)
/// so a repeated probe always observes the exact current peer tip.
pub fn fetch_peer_head(
    git_dir: &str,
    peer_url: &str,
    branch: &str,
    staging_ref: &str,
) -> Result<(), String> {
    let mut args = network_git_prefix(peer_url)?;
    let refspec = format!("+refs/heads/{branch}:{staging_ref}");
    args.extend([
        "fetch".to_string(),
        "--no-tags".to_string(),
        "--".to_string(),
        peer_url.to_string(),
        refspec,
    ]);
    must_run(git_dir, &[], &args).map(|_| ())
}

/// Validate a full ref name for an upstream push refspec (#34).
///
/// Rejects empty/non-`refs/` names, force (`+`) prefixes and the usual
/// character sequences that can escape the ref namespace.
pub fn valid_push_ref(ref_name: &str) -> bool {
    if ref_name.is_empty() || !ref_name.starts_with("refs/") || ref_name.len() > 250 {
        return false;
    }
    if ref_name.contains('+')
        || ref_name.contains("..")
        || ref_name.contains("@{")
        || ref_name.contains("//")
        || ref_name.ends_with(".lock")
        || ref_name.ends_with('/')
        || ref_name.contains(char::is_whitespace)
    {
        return false;
    }
    for c in ref_name.chars() {
        if matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\' | '\0') {
            return false;
        }
    }
    true
}

/// Extract a normalized lowercase hostname from an HTTP(S) URL for upstream
/// token-allowlist matching. Returns `None` for non-HTTP(S) or malformed URLs.
fn upstream_url_host(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme_lower = scheme.to_ascii_lowercase();
    if scheme_lower != "http" && scheme_lower != "https" {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(bracketed) = host_port.strip_prefix('[') {
        bracketed.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

/// True when `upstream_url`'s host is github.com, a `*.github.com` subdomain,
/// or listed in `GRAFT_UPSTREAM_ALLOWED_HOSTS` (comma-separated).
fn upstream_token_allowed_for_url(url: &str) -> bool {
    let Some(host) = upstream_url_host(url) else {
        return false;
    };
    if host == "github.com" || host.ends_with(".github.com") {
        return true;
    }
    std::env::var("GRAFT_UPSTREAM_ALLOWED_HOSTS").is_ok_and(|raw| {
        raw.split(',')
            .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
            .any(|h| !h.is_empty() && h == host)
    })
}

/// A configured bearer token may only be attached to allowlisted hosts over
/// HTTPS; plaintext `http://` never receives it.
fn token_may_be_sent(url: &str, token: &str) -> bool {
    !token.is_empty()
        && url.to_ascii_lowercase().starts_with("https://")
        && upstream_token_allowed_for_url(url)
}

/// Push `source_ref` to `dest_ref` on `upstream_url` using the isolated bare
/// repo as the source. Never uses `--force`; rejects force refspecs and direct
/// pushes to the protected default branch unless `policy` is
/// [`UpstreamPushPolicy::DefaultBranchFastForward`] (a non-force fast-forward
/// only; the remote still enforces FF).
///
/// Bearer auth is attached via `-c http.extraHeader=...` (never embedded in
/// the URL or logged) when `GRAFT_UPSTREAM_TOKEN`/`GITHUB_TOKEN` is present
/// and the URL is HTTPS. When neither token is set the process
/// environment is inherited untouched so host `~/.gitconfig` credential
/// helpers work naturally.
pub fn push_upstream(
    git_dir: &str,
    upstream_url: &str,
    source_ref: &str,
    dest_ref: &str,
    default_branch: &str,
    policy: UpstreamPushPolicy,
) -> Result<String, String> {
    let mut args = network_git_prefix(upstream_url).map_err(|e| redact_git_text(&e))?;
    let refspec = if matches!(policy, UpstreamPushPolicy::StagingRefDelete {}) {
        if !source_ref.is_empty()
            || !valid_push_ref(dest_ref)
            || !dest_ref.starts_with("refs/heads/graft-sync/")
        {
            return Err(format!(
                "StagingRefDelete permits only empty source_ref and refs/heads/graft-sync/* dest_ref (got {source_ref}:{dest_ref})"
            ));
        }
        format!(":{dest_ref}")
    } else {
        if !valid_push_ref(source_ref) || !valid_push_ref(dest_ref) {
            return Err(format!(
                "invalid upstream refspec {source_ref}:{dest_ref} (refs must be full refs/ names and must not contain a '+' force prefix)"
            ));
        }
        if dest_ref.contains('+') || source_ref.contains('+') {
            return Err("force-push ('+') refspecs are forbidden".to_string());
        }
        let default_ref = format!("refs/heads/{default_branch}");
        let is_default_branch = !default_branch.is_empty() && dest_ref == default_ref;
        if is_default_branch && matches!(policy, UpstreamPushPolicy::FeatureBranchOnly {}) {
            return Err(format!(
                "shadow_write_through forbids pushing directly to the protected default branch {default_ref}"
            ));
        }
        // DefaultBranchFastForward permits the default branch but the push below
        // carries no force flag/refspec; a non-fast-forward is rejected by git and
        // by the symmetric peer, so convergence stays lossless.
        format!("{source_ref}:{dest_ref}")
    };

    let token = std::env::var("GRAFT_UPSTREAM_TOKEN")
        .or_else(|_| std::env::var("GITHUB_TOKEN"))
        .unwrap_or_default();
    // Never attach a server bearer token over plaintext HTTP or to an
    // arbitrary host: only exact github.com / *.github.com hosts (or
    // explicitly allowlisted hosts) over HTTPS receive GRAFT_UPSTREAM_TOKEN.
    let may_send_token = token_may_be_sent(upstream_url, &token);

    // When no token is configured we pass an empty extra-env list; the child
    // inherits the full process environment (credential helpers, SSH agents,
    // proxies) exactly as launched.
    let mut env: Vec<String> = Vec::new();
    if may_send_token {
        env.push("GIT_CONFIG_COUNT=1".to_string());
        env.push("GIT_CONFIG_KEY_0=http.extraHeader".to_string());
        env.push(format!("GIT_CONFIG_VALUE_0=Authorization: Bearer {token}"));
    }
    args.extend([
        "push".to_string(),
        "--porcelain".to_string(),
        "--".to_string(),
        upstream_url.to_string(),
        refspec.clone(),
    ]);

    let out = run(git_dir, &env, &args).map_err(|e| redact_git_text(&e))?;
    if out.code != 0 {
        // Deliberately do not echo `args` (it may carry the Authorization
        // header value); redact URLs/credentials from the target URL and
        // git's own stdout/stderr before relaying them to callers.
        let stdout = redact_git_text(&out.stdout_lossy());
        let stderr = redact_git_text(&out.stderr_lossy());
        let safe_url = redact_git_text(upstream_url);
        return Err(format!(
            "git push --porcelain {refspec} to {safe_url} failed (exit {}): {stderr}{stdout}",
            out.code
        ));
    }
    Ok(format!(
        "{}{}",
        redact_git_text(&out.stdout_lossy()),
        redact_git_text(&out.stderr_lossy())
    ))
}

// ---------------------------------------------------------------------------
// Maintenance / stats / bundles
// ---------------------------------------------------------------------------

/// Count `.pack` files under `objects/pack`.
pub fn count_pack_files(git_dir: &str) -> i64 {
    let Ok(entries) = fs::read_dir(Path::new(git_dir).join("objects").join("pack")) else {
        return 0;
    };
    let mut n = 0i64;
    for e in entries.flatten() {
        if e.file_type().map(|t| t.is_file()).unwrap_or(false)
            && e.file_name().to_string_lossy().ends_with(".pack")
        {
            n += 1;
        }
    }
    n
}

/// Recursively sum regular-file sizes under `root`, skipping symlinks and
/// directory cycles and ignoring entries that vanish during concurrent repacks.
#[must_use]
pub fn dir_disk_bytes(root: &str) -> i64 {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    let root_path = Path::new(root);
    let Ok(root_meta) = fs::symlink_metadata(root_path) else {
        return 0;
    };
    let root_ft = root_meta.file_type();
    if root_ft.is_symlink() {
        return 0;
    }
    if root_ft.is_file() {
        return i64::try_from(root_meta.len()).unwrap_or(i64::MAX);
    }
    if !root_ft.is_dir() {
        return 0;
    }

    let mut total = 0i64;
    let mut stack = vec![root_path.to_path_buf()];
    #[cfg(unix)]
    let mut visited_dirs: HashSet<(u64, u64)> = HashSet::from([(root_meta.dev(), root_meta.ino())]);

    while let Some(dir) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            let ft = meta.file_type();
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                #[cfg(unix)]
                if !visited_dirs.insert((meta.dev(), meta.ino())) {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() {
                let sz = i64::try_from(meta.len()).unwrap_or(i64::MAX);
                total = total.saturating_add(sz);
            }
        }
    }
    total
}

/// Write a commit-graph (best effort).
pub fn write_commit_graph(git_dir: &str) -> bool {
    run(
        git_dir,
        &[],
        &[
            "commit-graph".into(),
            "write".into(),
            "--reachable".into(),
            "--changed-paths".into(),
        ],
    )
    .map(|o| o.code == 0)
    .unwrap_or(false)
}

/// Incrementally update the commit-graph after a fetch (best effort).
/// Skips spawning git on shallow repositories where git writes no graph.
pub fn write_commit_graph_incremental(git_dir: &str) -> bool {
    if fs::metadata(Path::new(git_dir).join("shallow")).is_ok_and(|m| m.len() > 0) {
        return false;
    }
    run(
        git_dir,
        &[],
        &[
            "commit-graph".into(),
            "write".into(),
            "--reachable".into(),
            "--changed-paths".into(),
            "--split".into(),
        ],
    )
    .map(|o| o.code == 0)
    .unwrap_or(false)
}

/// Outcome of one non-destructive ODB + ref-table maintenance pass (#18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OdbMaintenanceStats {
    pub packs_before: i64,
    pub packs_after: i64,
    pub ref_tables_before: i64,
    pub ref_tables_after: i64,
    pub commit_graph_written: bool,
}

fn count_loose_refs_recursive(dir: &Path) -> i64 {
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0i64;
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            n += count_loose_refs_recursive(&path);
        } else if ft.is_file() {
            n += 1;
        }
    }
    n
}

/// Count reftable `.ref` stack slices (for reftable repos) or loose ref files
/// (for files-backend repos) so callers can observe ref compaction (#18).
#[must_use]
pub fn count_ref_fragments(git_dir: &str) -> i64 {
    let reftable_dir = Path::new(git_dir).join("reftable");
    if reftable_dir.is_dir() {
        let Ok(rd) = fs::read_dir(&reftable_dir) else {
            return 0;
        };
        return rd
            .flatten()
            .filter(|e| {
                e.file_type().is_ok_and(|ft| ft.is_file())
                    && e.file_name().to_str().is_some_and(|n| n.ends_with(".ref"))
            })
            .count() as i64;
    }
    count_loose_refs_recursive(&Path::new(git_dir).join("refs"))
}

fn odb_cruft_threshold_bytes() -> u64 {
    std::env::var("GRAFT_ODB_CRUFT_THRESHOLD_MIB")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|mib| mib.saturating_mul(1024 * 1024))
        .unwrap_or(256 * 1024 * 1024)
}

fn odb_cruft_expiration() -> String {
    std::env::var("GRAFT_ODB_CRUFT_EXPIRATION")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| "2.hours.ago".to_string())
}

fn odb_cruft_interval() -> std::time::Duration {
    let secs = std::env::var("GRAFT_ODB_CRUFT_INTERVAL_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(21_600);
    std::time::Duration::from_secs(secs)
}

fn odb_cruft_pack_trigger() -> i64 {
    std::env::var("GRAFT_ODB_CRUFT_PACK_TRIGGER")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(8)
}

const CRUFT_REPACK_STAMP: &str = "graft-cruft-repack.stamp";

fn cruft_repack_due_with(
    git_dir: &str,
    packs_before: i64,
    threshold_bytes: u64,
    interval: std::time::Duration,
    pack_trigger: i64,
) -> bool {
    if pack_dir_bytes(git_dir) < threshold_bytes {
        return false;
    }
    if packs_before >= pack_trigger {
        return true;
    }
    let stamp = Path::new(git_dir).join(CRUFT_REPACK_STAMP);
    let Ok(meta) = fs::metadata(&stamp) else {
        return true;
    };
    let Ok(mtime) = meta.modified() else {
        return true;
    };
    SystemTime::now()
        .duration_since(mtime)
        .map_or(true, |age| age >= interval)
}

fn cruft_repack_due(git_dir: &str, packs_before: i64) -> bool {
    cruft_repack_due_with(
        git_dir,
        packs_before,
        odb_cruft_threshold_bytes(),
        odb_cruft_interval(),
        odb_cruft_pack_trigger(),
    )
}

fn pack_dir_bytes(git_dir: &str) -> u64 {
    let Ok(rd) = fs::read_dir(Path::new(git_dir).join("objects").join("pack")) else {
        return 0;
    };
    rd.flatten()
        .filter_map(|e| e.metadata().ok())
        .filter(|m| m.is_file())
        .map(|m| m.len())
        .sum()
}

/// Remove orphaned `objects/pack/tmp_pack_*` temp files older than `max_age`.
pub fn clean_stale_tmp_packs(git_dir: &str, max_age: std::time::Duration) -> usize {
    let Ok(rd) = fs::read_dir(Path::new(git_dir).join("objects").join("pack")) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in rd.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if !name_str.starts_with("tmp_pack_") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if stale && fs::remove_file(entry.path()).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// Geometric repack + cruft expiration + midx + explicit pack-refs / reftable
/// compaction + commit-graph (#18).
///
/// Prunes dangling shallow boundaries after repacking so shallow repositories
/// Shared per-repository operation lock serialized across `shadow_fetch`,
/// `peer_sync`, `maintain`, and Smart HTTP read-through pull-on-miss so
/// concurrent `git fetch` and `git repack` / `pack-refs` never collide.
#[must_use]
pub fn repo_op_lock(git_dir: &Path) -> Arc<Mutex<()>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let map = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = map
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.len() > 256 {
        guard.retain(|k, v| k == git_dir || Arc::strong_count(v) > 1);
    }
    Arc::clone(
        guard
            .entry(git_dir.to_path_buf())
            .or_insert_with(|| Arc::new(Mutex::new(()))),
    )
}

/// Return the subset of `oids` missing from `git_dir` using a single
/// `git cat-file --batch-check` subprocess.
#[must_use]
pub fn batch_missing_objects(git_dir: &str, oids: &[String]) -> Vec<String> {
    if oids.is_empty() {
        return Vec::new();
    }
    let mut input = String::with_capacity(oids.len() * 41);
    for oid in oids {
        input.push_str(oid);
        input.push('\n');
    }
    let mut cmd = Command::new("git");
    cmd.args([
        "--git-dir",
        git_dir,
        "cat-file",
        "--batch-check=%(objectname)",
    ])
    .env("GIT_TERMINAL_PROMPT", "0")
    .env("LC_ALL", "C")
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return oids.to_vec();
    };
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(input.as_bytes());
    }
    let Ok(out) = child.wait_with_output() else {
        return oids.to_vec();
    };
    if !out.status.success() {
        return oids.to_vec();
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut missing = Vec::new();
    for (oid, line) in oids.iter().zip(stdout.lines()) {
        if line.ends_with(" missing") || line.is_empty() {
            missing.push(oid.clone());
        }
    }
    if stdout.lines().count() < oids.len() {
        missing.extend(oids[stdout.lines().count()..].iter().cloned());
    }
    missing
}

/// Return the subset of exact `refs` not currently present in `git_dir` using a
/// single `git for-each-ref` subprocess.
#[must_use]
pub fn batch_missing_refs(git_dir: &str, refs: &[String]) -> Vec<String> {
    if refs.is_empty() {
        return Vec::new();
    }
    let mut args = vec![
        "for-each-ref".to_string(),
        "--format=%(refname)".to_string(),
        "--".to_string(),
    ];
    args.extend(refs.iter().cloned());
    let Ok(out) = run(git_dir, &[], &args) else {
        return refs.to_vec();
    };
    if out.code != 0 {
        return refs.to_vec();
    }
    let present: HashSet<&str> = std::str::from_utf8(&out.stdout)
        .unwrap_or("")
        .lines()
        .filter(|l| !l.is_empty())
        .collect();
    refs.iter()
        .filter(|r| !present.contains(r.as_str()))
        .cloned()
        .collect()
}

/// Prune expired ephemeral read-through refs (`refs/graft/ondemand/*` and
/// `refs/pull/*`) so on-demand fetches never cause unbounded ref/ODB growth.
pub fn prune_ephemeral_read_through_refs(
    git_dir: &str,
    max_age_secs: u64,
    max_pull_refs: usize,
) -> usize {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let Ok(out) = run(
        git_dir,
        &[],
        &[
            "for-each-ref".to_string(),
            "--format=%(refname)\t%(committerdate:unix)".to_string(),
            "refs/graft/ondemand/".to_string(),
            "refs/graft/train/batch/".to_string(),
            "refs/pull/".to_string(),
        ],
    ) else {
        return 0;
    };
    if out.code != 0 || out.stdout.is_empty() {
        return 0;
    }
    let mut to_delete: Vec<String> = Vec::new();
    let mut pull_refs: Vec<(u64, String)> = Vec::new();
    let mut train_batch_refs: Vec<(u64, String)> = Vec::new();
    let mut ondemand_refs: Vec<(u64, String)> = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let Some((name, ts_raw)) = line.split_once('\t') else {
            continue;
        };
        let commit_ts = ts_raw.trim().parse::<u64>().unwrap_or(0);
        if let Some(rest) = name.strip_prefix("refs/graft/ondemand/") {
            let ref_ts = rest
                .split_once('-')
                .and_then(|(s, _)| s.parse::<u64>().ok())
                .unwrap_or(commit_ts);
            if now.saturating_sub(ref_ts) > max_age_secs {
                to_delete.push(name.to_string());
            } else {
                ondemand_refs.push((ref_ts, name.to_string()));
            }
        } else if name.starts_with("refs/graft/train/batch/") {
            if now.saturating_sub(commit_ts) > max_age_secs {
                to_delete.push(name.to_string());
            } else {
                train_batch_refs.push((commit_ts, name.to_string()));
            }
        } else if name.starts_with("refs/pull/") {
            if now.saturating_sub(commit_ts) > max_age_secs {
                to_delete.push(name.to_string());
            } else {
                pull_refs.push((commit_ts, name.to_string()));
            }
        }
    }
    if pull_refs.len() > max_pull_refs {
        pull_refs.sort_unstable_by_key(|b| std::cmp::Reverse(b.0));
        for (_, name) in pull_refs.into_iter().skip(max_pull_refs) {
            to_delete.push(name);
        }
    }
    const MAX_TRAIN_BATCH_REFS: usize = 64;
    if train_batch_refs.len() > MAX_TRAIN_BATCH_REFS {
        train_batch_refs.sort_unstable_by_key(|b| std::cmp::Reverse(b.0));
        for (_, name) in train_batch_refs.into_iter().skip(MAX_TRAIN_BATCH_REFS) {
            to_delete.push(name);
        }
    }
    const MAX_ONDEMAND_REFS: usize = 256;
    if ondemand_refs.len() > MAX_ONDEMAND_REFS {
        ondemand_refs.sort_unstable_by_key(|b| std::cmp::Reverse(b.0));
        for (_, name) in ondemand_refs.into_iter().skip(MAX_ONDEMAND_REFS) {
            to_delete.push(name);
        }
    }
    if to_delete.is_empty() {
        return 0;
    }
    let mut stdin_buf = String::with_capacity(to_delete.len() * 64);
    for r in &to_delete {
        stdin_buf.push_str("delete ");
        stdin_buf.push_str(r);
        stdin_buf.push('\n');
    }
    let mut cmd = Command::new("git");
    cmd.args(["--git-dir", git_dir, "update-ref", "--stdin"])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return 0;
    };
    if let Some(mut sin) = child.stdin.take() {
        let _ = sin.write_all(stdin_buf.as_bytes());
    }
    if child.wait().is_ok_and(|s| s.success()) {
        to_delete.len()
    } else {
        0
    }
}

const MAINTAIN_IDLE_STAMP: &str = "graft-maintain-idle.stamp";

fn has_loose_objects(git_dir: &str) -> bool {
    let Ok(rd) = fs::read_dir(Path::new(git_dir).join("objects")) else {
        return false;
    };
    rd.flatten().any(|e| {
        e.file_name()
            .to_str()
            .is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            && fs::read_dir(e.path())
                .ok()
                .and_then(|mut it| it.next())
                .is_some()
    })
}

fn has_commit_graph(git_dir: &str) -> bool {
    let info = Path::new(git_dir).join("objects").join("info");
    info.join("commit-graph").is_file()
        || info
            .join("commit-graphs")
            .join("commit-graph-chain")
            .is_file()
}

fn maintain_state_fingerprint(git_dir: &str) -> Option<String> {
    use crate::read_cache::{file_stamp, pack_dir_stamp, reftable_stamp, shallow_stamp};
    let root = Path::new(git_dir);
    let pack = pack_dir_stamp(root);
    let shallow = shallow_stamp(root);
    let refs = if root.join("reftable").is_dir() {
        reftable_stamp(root).map(|(m, b)| format!("rt:{m:?}:{}", String::from_utf8_lossy(&b)))
    } else {
        file_stamp(&root.join("packed-refs")).map(|m| format!("pr:{m:?}"))
    };
    let cg_mono = file_stamp(&root.join("objects/info/commit-graph"));
    let cg_chain = file_stamp(&root.join("objects/info/commit-graphs/commit-graph-chain"));
    Some(format!(
        "{pack:?}|{shallow:?}|{refs:?}|{cg_mono:?}|{cg_chain:?}"
    ))
}

/// Soundness-preserving idle guard: returns true only when no packs, loose
/// objects, ref fragments, shallow boundary, or commit-graph changed since
/// the last completed [`maintain_odb`] pass and no cruft repack is due.
#[must_use]
pub fn maintain_odb_is_idle(git_dir: &str) -> bool {
    let packs = count_pack_files(git_dir);
    if cruft_repack_due(git_dir, packs) || has_loose_objects(git_dir) {
        return false;
    }
    let uses_reftable = Path::new(git_dir).join("reftable").is_dir();
    let ref_frags = count_ref_fragments(git_dir);
    if (uses_reftable && ref_frags > 1) || (!uses_reftable && ref_frags > 0) {
        return false;
    }
    let is_shallow = Path::new(git_dir).join("shallow").exists();
    if !is_shallow && !has_commit_graph(git_dir) {
        return false;
    }
    let Some(fp) = maintain_state_fingerprint(git_dir) else {
        return false;
    };
    fs::read_to_string(Path::new(git_dir).join(MAINTAIN_IDLE_STAMP))
        .ok()
        .is_some_and(|saved| saved == fp)
}

/// stay consistent.
pub fn maintain_odb(git_dir: &str) -> Result<OdbMaintenanceStats, String> {
    let _ = clean_stale_tmp_packs(git_dir, std::time::Duration::from_secs(3600));
    let pruned_ephemeral = prune_ephemeral_read_through_refs(git_dir, 24 * 3600, 64);
    let packs_before = count_pack_files(git_dir);
    let ref_tables_before = count_ref_fragments(git_dir);
    let is_shallow = Path::new(git_dir).join("shallow").exists();
    let uses_reftable = Path::new(git_dir).join("reftable").is_dir();
    if pruned_ephemeral == 0 && maintain_odb_is_idle(git_dir) {
        return Ok(OdbMaintenanceStats {
            packs_before,
            packs_after: packs_before,
            ref_tables_before,
            ref_tables_after: ref_tables_before,
            commit_graph_written: !is_shallow,
        });
    }

    let mut geometric = vec![
        "repack".to_string(),
        "--geometric=2".to_string(),
        "-d".to_string(),
        "--write-midx".to_string(),
    ];
    if !is_shallow {
        geometric.push("--write-bitmap-index".to_string());
    }
    let mut cruft_ran = false;
    let repacked = if cruft_repack_due(git_dir, packs_before) {
        let mut cruft = vec![
            "repack".to_string(),
            "-a".to_string(),
            "-d".to_string(),
            "--cruft".to_string(),
            format!("--cruft-expiration={}", odb_cruft_expiration()),
            "--write-midx".to_string(),
        ];
        if !is_shallow {
            cruft.push("--write-bitmap-index".to_string());
        }
        if must_run(git_dir, &[], &cruft).is_ok() {
            let _ = fs::write(Path::new(git_dir).join(CRUFT_REPACK_STAMP), b"");
            cruft_ran = true;
            true
        } else {
            must_run(git_dir, &[], &geometric).is_ok()
        }
    } else {
        must_run(git_dir, &[], &geometric).is_ok()
    };
    if !repacked {
        // Older git / single-pack shallow repos may reject --write-midx.
        must_run(git_dir, &[], &["repack".into(), "-a".into(), "-d".into()])
            .map_err(|e| format!("repack failed (cruft/geometric and fallback): {e}"))?;
    }
    if is_shallow {
        let _ = prune_dangling_shallow_entries(git_dir);
    }
    // Step 1: auto-pack refs; Step 2: if reftable stack still has multiple
    // slices (or loose refs remain), run explicit `git pack-refs --all` to
    // compact reftable stacks down to a single table without altering shallow.
    let _ = run(git_dir, &[], &["pack-refs".into(), "--auto".into()]);
    let after_auto = count_ref_fragments(git_dir);
    if (uses_reftable && after_auto > 1) || (!uses_reftable && after_auto > 0) {
        let _ = run(git_dir, &[], &["pack-refs".into(), "--all".into()]);
    }
    let cg_ok = if !cruft_ran && !is_shallow && has_commit_graph(git_dir) {
        write_commit_graph_incremental(git_dir) || write_commit_graph(git_dir)
    } else {
        write_commit_graph(git_dir)
    };
    if (is_shallow || cg_ok)
        && let Some(fp) = maintain_state_fingerprint(git_dir)
    {
        let _ = fs::write(Path::new(git_dir).join(MAINTAIN_IDLE_STAMP), fp);
    }
    let packs_after = count_pack_files(git_dir);
    let ref_tables_after = count_ref_fragments(git_dir);
    Ok(OdbMaintenanceStats {
        packs_before,
        packs_after,
        ref_tables_before,
        ref_tables_after,
        commit_graph_written: cg_ok,
    })
}

/// Atomically create a full bundle for `refs/heads/<branch>` at `out_path`.
pub fn create_bundle(git_dir: &str, branch: &str, out_path: &str) -> Result<i64, String> {
    let branch = if branch.is_empty() { "main" } else { branch };
    create_bundle_revspec(git_dir, &format!("refs/heads/{branch}"), out_path)
}

/// Atomically create an incremental bundle `<base_oid>..refs/heads/<branch>`
/// at `out_path` (#11).
pub fn create_incremental_bundle(
    git_dir: &str,
    base_oid: &str,
    branch: &str,
    out_path: &str,
) -> Result<i64, String> {
    let branch = if branch.is_empty() { "main" } else { branch };
    if base_oid.len() != 40 || !base_oid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "invalid base_oid for incremental bundle: {base_oid:?}"
        ));
    }
    create_bundle_revspec(
        git_dir,
        &format!("{base_oid}..refs/heads/{branch}"),
        out_path,
    )
}

fn create_bundle_revspec(git_dir: &str, revspec: &str, out_path: &str) -> Result<i64, String> {
    let out = Path::new(out_path);
    if let Some(parent) = out.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("bundle mkdir: {e}"))?;
    }
    let tmp = format!("{out_path}.tmp");
    let lock = format!("{tmp}.lock");
    let _ = fs::remove_file(&tmp);
    let _ = fs::remove_file(&lock);
    if let Err(e) = must_run(
        git_dir,
        &[],
        &[
            "bundle".into(),
            "create".into(),
            tmp.clone(),
            revspec.into(),
        ],
    ) {
        let _ = fs::remove_file(&tmp);
        let _ = fs::remove_file(&lock);
        return Err(e);
    }
    fs::rename(&tmp, out).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("rename bundle: {e}")
    })?;
    let meta = fs::metadata(out).map_err(|e| format!("stat bundle: {e}"))?;
    Ok(meta.len() as i64)
}

// ---------------------------------------------------------------------------
// Fetch / bundles ingest
// ---------------------------------------------------------------------------

/// Fetch standard heads, changes and COB refs from a peer Graft node.
pub fn fetch_peer_cobs(git_dir: &str, peer_url: &str) -> Result<(), String> {
    let mut args = network_git_prefix(peer_url)?;
    // Federation peers must see the internal `refs/graft/cob/*` namespace,
    // which the default smart-HTTP advertisement hides from ordinary clients.
    // Request the trusted `all` view via the existing X-Graft-View knob.
    args.extend([
        "-c".to_string(),
        "http.extraHeader=X-Graft-View: all".to_string(),
        "fetch".to_string(),
        "--no-tags".to_string(),
        "--".to_string(),
        peer_url.to_string(),
        "+refs/heads/*:refs/graft/peer-heads/*".to_string(),
        "+refs/changes/*:refs/changes/*".to_string(),
        "+refs/graft/cob/*:refs/graft/cob/*".to_string(),
    ]);
    must_run(git_dir, &[], &args).map(|_| ())
}

/// Top-level bare repository lockfiles that a killed `git fetch`/`gc` process can orphan.
const STALE_BARE_LOCKS: &[&str] = &[
    "shallow.lock",
    "packed-refs.lock",
    "config.lock",
    "HEAD.lock",
];

/// Remove orphaned top-level bare Git lockfiles older than `max_age`.
///
/// Only touches the fixed `STALE_BARE_LOCKS` whitelist in `git_dir` (never recursive).
/// Returns the filenames removed so callers can log/surface recovery.
pub fn clean_stale_locks(git_dir: &str, max_age: std::time::Duration) -> Vec<String> {
    let dir = Path::new(git_dir);
    let now = SystemTime::now();
    let mut removed = Vec::new();
    for name in STALE_BARE_LOCKS {
        let p = dir.join(name);
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !meta.file_type().is_file() {
            continue;
        }
        let stale = meta
            .modified()
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= max_age);
        if stale && fs::remove_file(&p).is_ok() {
            removed.push((*name).to_string());
        }
    }
    removed
}

/// Drop any OID lines in `$GIT_DIR/shallow` that no longer exist in the local ODB.
///
/// `git gc` pruning closed PR refs can leave dangling shallow boundary OIDs that
/// cause subsequent `git fetch --depth=...` calls to fail with
/// `fatal: error in object: unshallow <oid>`.
pub fn prune_dangling_shallow_entries(git_dir: &str) -> usize {
    let shallow_path = Path::new(git_dir).join("shallow");
    let Ok(raw) = fs::read_to_string(&shallow_path) else {
        return 0;
    };
    let mut candidates: Vec<&str> = Vec::new();
    let mut dropped = 0usize;
    for line in raw.lines() {
        let oid = line.trim();
        if oid.is_empty() {
            continue;
        }
        if is_hex_oid(oid) {
            candidates.push(oid);
        } else {
            dropped += 1;
        }
    }
    let mut kept: Vec<&str> = Vec::with_capacity(candidates.len());
    if !candidates.is_empty() {
        let mut stdin = String::with_capacity(candidates.len() * 52);
        for oid in &candidates {
            stdin.push_str(oid);
            stdin.push_str("^{commit}\n");
        }
        let Ok(out) = run_with_stdin(
            git_dir,
            &[],
            &["cat-file".into(), "--batch-check".into()],
            Some(stdin.as_bytes()),
        ) else {
            return 0;
        };
        if out.code != 0 {
            return 0;
        }
        let stdout = out.stdout_lossy();
        let results: Vec<&str> = stdout.lines().collect();
        if results.len() != candidates.len() {
            return 0;
        }
        for (oid, line) in candidates.into_iter().zip(results) {
            if line.split_whitespace().nth(1) == Some("commit") {
                kept.push(oid);
            } else {
                dropped += 1;
            }
        }
    }
    if dropped == 0 {
        return 0;
    }
    if kept.is_empty() {
        let _ = fs::remove_file(&shallow_path);
    } else {
        let tmp = Path::new(git_dir).join(format!(".shallow.prune.{}", std::process::id()));
        let mut body = kept.join("\n");
        body.push('\n');
        if fs::write(&tmp, body).is_ok() && fs::rename(&tmp, &shallow_path).is_err() {
            let _ = fs::remove_file(&tmp);
        }
    }
    dropped
}

fn is_systemic_git_error(detail: &str) -> bool {
    let lower = detail.to_ascii_lowercase();
    [
        "unable to create '",
        ".lock': file exists",
        "error in object: unshallow",
        "could not resolve host",
        "authentication failed",
        "could not read from remote repository",
        "failed to connect",
        "connection timed out",
        "connection refused",
        "unable to access",
        "ssl certificate",
        "the requested url returned error: 5",
        "not a git repository",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Fetch PR heads in one batch, bisecting on per-ref failures while aborting
/// immediately on systemic (lock / network / auth) errors.
#[must_use]
pub fn fetch_pr_refs_bisect(
    git_dir: &str,
    upstream_url: &str,
    depth: i64,
    nums: &[i64],
) -> Vec<String> {
    if nums.is_empty() {
        return Vec::new();
    }
    let safe_url = redact_git_text(upstream_url);
    let mut args = match network_git_prefix(upstream_url) {
        Ok(prefix) => prefix,
        Err(err) => {
            let err = redact_git_text(&err);
            if nums.len() == 1 {
                return vec![format!(
                    "PR #{} fetch failed: {err} (remote {safe_url})",
                    nums[0]
                )];
            }
            return vec![format!(
                "PR batch fetch aborted (invalid remote url across {} PRs): {err} (remote {safe_url})",
                nums.len()
            )];
        }
    };
    args.extend(["fetch".to_string(), "--no-tags".to_string()]);
    if depth > 0 {
        args.push(format!("--depth={depth}"));
    }
    args.push("--".to_string());
    args.push(upstream_url.to_string());
    for n in nums {
        args.push(format!("+refs/pull/{n}/head:refs/graft/upstream-pr/{n}"));
    }
    let detail = match run(git_dir, &[], &args) {
        Ok(o) if o.code == 0 => return Vec::new(),
        Ok(o) => {
            let stderr = redact_git_text(&o.stderr_lossy());
            let err = stderr.trim();
            if !err.is_empty() {
                err.to_string()
            } else {
                let stdout = redact_git_text(&o.stdout_lossy());
                let out = stdout.trim();
                if !out.is_empty() {
                    out.to_string()
                } else {
                    format!("git fetch exited with status {}", o.code)
                }
            }
        }
        Err(e) => redact_git_text(&e),
    };
    if nums.len() == 1 {
        return vec![format!(
            "PR #{} fetch failed: {detail} (remote {safe_url})",
            nums[0]
        )];
    }
    if is_systemic_git_error(&detail) {
        return vec![format!(
            "PR batch fetch aborted (systemic error across {} PRs): {detail} (remote {safe_url})",
            nums.len()
        )];
    }
    let mid = nums.len() / 2;
    let mut warnings = fetch_pr_refs_bisect(git_dir, upstream_url, depth, &nums[..mid]);
    warnings.extend(fetch_pr_refs_bisect(
        git_dir,
        upstream_url,
        depth,
        &nums[mid..],
    ));
    warnings
}

/// Isolated temporary quarantine object directory for spawn bundle ingest.
///
/// `git bundle unbundle` writes incoming objects into `<root>/objects` while
/// the live repository ODB is exposed only as a read-only alternate. The
/// caller runs every quarantine/policy check against this view and migrates
/// only approved reachable objects into the live ODB afterwards; dropping the
/// guard removes the entire quarantine directory on every success or failure.
pub struct BundleQuarantine {
    root: PathBuf,
    objects: PathBuf,
}

const QUARANTINE_DIR_PREFIX: &str = "graft-bundle-quarantine-";
const QUARANTINE_STALE_AGE: Duration = Duration::from_secs(3600);

/// Create a directory exclusively with `0700` permissions (no pre-existing
/// path/symlink is ever followed: `mkdir` fails `AlreadyExists` instead).
fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Best-effort sweep of stale `graft-bundle-quarantine-*` directories left by
/// crashed runs. Only plain directories (never symlinks) older than `max_age`
/// are removed, so active quarantine dirs stay untouched.
fn sweep_stale_quarantine_dirs_in(base: &Path, max_age: Duration) -> usize {
    let Ok(entries) = fs::read_dir(base) else {
        return 0;
    };
    let now = SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let name = entry.file_name();
        if !name.to_string_lossy().starts_with(QUARANTINE_DIR_PREFIX) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_dir() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let age = now.duration_since(modified).unwrap_or(Duration::ZERO);
        if age < max_age {
            continue;
        }
        if fs::remove_dir_all(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn maybe_sweep_stale_quarantine_dirs() {
    let _ = sweep_stale_quarantine_dirs_in(&std::env::temp_dir(), QUARANTINE_STALE_AGE);
}

impl BundleQuarantine {
    pub fn create() -> Result<Self, String> {
        maybe_sweep_stale_quarantine_dirs();
        let base = std::env::temp_dir();
        for _ in 0..32 {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let root = base.join(format!(
                "{QUARANTINE_DIR_PREFIX}{}-{nanos}-{seq}",
                std::process::id()
            ));
            match create_private_dir(&root) {
                Ok(()) => {
                    let objects = root.join("objects");
                    let pack = objects.join("pack");
                    if let Err(e) =
                        create_private_dir(&objects).and_then(|_| create_private_dir(&pack))
                    {
                        let _ = fs::remove_dir_all(&root);
                        return Err(format!("create quarantine object dir: {e}"));
                    }
                    return Ok(Self { root, objects });
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("create quarantine dir: {e}")),
            }
        }
        Err("create quarantine dir: exhausted collision retries".to_string())
    }

    /// Git environment overrides isolating object writes to the quarantine
    /// while allowing reads of the live repository ODB via alternates.
    #[must_use]
    pub fn extra_env(&self, git_dir: &str) -> Vec<String> {
        let live_objects = Path::new(git_dir).join("objects");
        vec![
            format!("GIT_OBJECT_DIRECTORY={}", self.objects.display()),
            format!(
                "GIT_ALTERNATE_OBJECT_DIRECTORIES={}",
                live_objects.display()
            ),
        ]
    }
}

impl Drop for BundleQuarantine {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

/// Unbundle bytes into an isolated quarantine object directory, returning the
/// single bundle head OID. Multi-ref bundles are rejected fail-closed.
pub fn unbundle_objects_quarantined(
    git_dir: &str,
    bundle_data: &[u8],
    quarantine: &BundleQuarantine,
    extra_env: &[String],
) -> Result<String, String> {
    let tmp_path = quarantine.root.join("input.bundle");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("create temp bundle: {e}"))?;
        f.write_all(bundle_data)
            .map_err(|e| format!("write temp bundle: {e}"))?;
        f.sync_all().map_err(|e| format!("sync temp bundle: {e}"))?;
    }
    let out = must_run(
        git_dir,
        extra_env,
        &[
            "bundle".into(),
            "unbundle".into(),
            tmp_path.display().to_string(),
        ],
    )?;
    let mut heads: Vec<String> = Vec::new();
    for line in out.split('\n') {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() >= 2 && is_hex_oid(fields[0]) {
            heads.push(fields[0].to_string());
        }
    }
    if heads.is_empty() {
        return Err("bundle contained no refs".to_string());
    }
    if heads.len() > 1 {
        return Err(format!(
            "bundle must contain exactly one ref, got {}",
            heads.len()
        ));
    }
    Ok(heads.remove(0))
}

/// Migrate ONLY the objects reachable from approved `head` (minus `base`) from
/// the quarantine ODB into the live repository ODB after all checks pass.
/// Unreachable extra objects bundled alongside the ref are never migrated.
pub fn migrate_quarantined_objects(
    git_dir: &str,
    extra_env: &[String],
    base: &str,
    head: &str,
) -> Result<(), String> {
    validate_git_rev_arg(head)?;
    let revs = if base.is_empty() || base == ZERO_OID {
        format!("{head}\n")
    } else {
        validate_git_rev_arg(base)?;
        format!("{head}\n^{base}\n")
    };
    let packed = run_with_stdin(
        git_dir,
        extra_env,
        &["pack-objects".into(), "--stdout".into(), "--revs".into()],
        Some(revs.as_bytes()),
    )?;
    if packed.code != 0 {
        return Err(format!(
            "git pack-objects failed while migrating quarantine: {}",
            packed.stderr_lossy()
        ));
    }
    if packed.stdout.is_empty() {
        return Err("quarantine migration produced an empty pack".to_string());
    }
    let indexed = run_with_stdin(
        git_dir,
        &[],
        &["index-pack".into(), "--stdin".into(), "--fix-thin".into()],
        Some(&packed.stdout),
    )?;
    if indexed.code != 0 {
        return Err(format!(
            "git index-pack failed while migrating quarantine: {}",
            indexed.stderr_lossy()
        ));
    }
    Ok(())
}

/// Shell-quote a path for embedding in a POSIX `sh -c` wrapper.
pub fn shell_quote(path: &OsStr) -> String {
    let s = path.to_string_lossy();
    if s.chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '-' | '_' | ':' | '~'))
    {
        s.into_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

// ---------------------------------------------------------------------------
// Read-only code browsing (web console)
// ---------------------------------------------------------------------------

/// Classification for browse failures so the DP/CP boundary can map them to
/// 400 / 404 / 500 instead of flattening every git error to 500.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowseError {
    BadRequest(String),
    NotFound(String),
    Internal(String),
}

impl BrowseError {
    fn bad_request(msg: impl Into<String>) -> Self {
        Self::BadRequest(msg.into())
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self::NotFound(msg.into())
    }
    fn internal(msg: impl Into<String>) -> Self {
        Self::Internal(msg.into())
    }
}

/// Strict revision validation. Every caller-supplied revision is passed to git
/// as a single argv element (never through a shell), but option/range injection
/// is still rejected fail-closed before the subprocess is spawned.
pub fn validate_rev(rev: &str) -> Result<(), BrowseError> {
    graft_core::model::validate_git_revision(rev).map_err(BrowseError::bad_request)
}

/// Validate and normalize a repository-relative path. Trailing `/` separators
/// are trimmed; absolute paths, backslashes, NUL/control bytes and `.`/`..`
/// segments are rejected. Returns the normalized path (empty only when
/// `allow_empty` is true).
pub fn validate_rel_path(path: &str, allow_empty: bool) -> Result<String, BrowseError> {
    let trimmed = path.trim_end_matches('/');
    if trimmed.is_empty() {
        if allow_empty {
            return Ok(String::new());
        }
        return Err(BrowseError::bad_request("path must not be empty"));
    }
    if trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return Err(BrowseError::bad_request("path must be relative"));
    }
    if trimmed.contains('\\') {
        return Err(BrowseError::bad_request(
            "path must not contain backslashes",
        ));
    }
    for b in trimmed.bytes() {
        if b == 0 || b.is_ascii_control() {
            return Err(BrowseError::bad_request(
                "path must not contain NUL or control characters",
            ));
        }
    }
    for segment in trimmed.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(BrowseError::bad_request(format!(
                "invalid path segment {segment:?}"
            )));
        }
    }
    Ok(trimmed.to_string())
}

/// Resolve a revision to its peeled commit or tree OID, using the atomic
/// reftable `tables.list` cache when `extra_env` is empty.
fn resolve_peeled_oid(
    git_dir: &str,
    extra_env: &[String],
    rev: &str,
    kind: crate::read_cache::RefKind,
    peel: &str,
    err_label: &str,
) -> Result<String, BrowseError> {
    validate_rev(rev)?;
    let dir = Path::new(git_dir);
    let rt_stamp = crate::read_cache::reftable_ref_stamp(dir, extra_env, rev);
    if let Some(ref stamp) = rt_stamp
        && let Some(oid) = crate::read_cache::get_cached_ref(dir, rev, kind, stamp)
    {
        return Ok(oid);
    }
    let out = run(
        git_dir,
        extra_env,
        &[
            "rev-parse".into(),
            "--verify".into(),
            "--quiet".into(),
            "--end-of-options".into(),
            format!("{rev}^{{{peel}}}"),
        ],
    )
    .map_err(BrowseError::internal)?;
    if out.code != 0 {
        return Err(BrowseError::not_found(format!(
            "unknown {err_label} {rev:?}"
        )));
    }
    let oid = out.stdout_lossy().trim().to_string();
    if oid.is_empty() {
        return Err(BrowseError::not_found(format!(
            "unknown {err_label} {rev:?}"
        )));
    }
    if let Some(stamp) = rt_stamp {
        crate::read_cache::put_cached_ref_if_fresh(dir, rev, kind, stamp, oid.clone());
    }
    Ok(oid)
}

/// Resolve a revision to its peeled commit OID. Any failure is `NotFound` so
/// the HTTP layer can answer 404 for unknown refs/revisions.
pub(crate) fn resolve_commit_oid(
    git_dir: &str,
    extra_env: &[String],
    rev: &str,
) -> Result<String, BrowseError> {
    resolve_peeled_oid(
        git_dir,
        extra_env,
        rev,
        crate::read_cache::RefKind::Commit {},
        "commit",
        "revision",
    )
}

/// Resolve a revision to its peeled tree OID (accepts tree SHAs, commits, or
/// tags pointing to a commit/tree, #19).
pub(crate) fn resolve_tree_oid(
    git_dir: &str,
    extra_env: &[String],
    rev: &str,
) -> Result<String, BrowseError> {
    resolve_peeled_oid(
        git_dir,
        extra_env,
        rev,
        crate::read_cache::RefKind::Tree {},
        "tree",
        "tree",
    )
}

/// Read at most `cap` bytes from a spawned git child, killing it as soon as
/// the cap is exceeded. `truncated` is true when more than `cap` bytes were
/// available.
struct CappedBytes {
    data: Vec<u8>,
    truncated: bool,
}

fn run_capped(
    git_dir: &str,
    extra_env: &[String],
    args: &[String],
    cap: usize,
) -> Result<CappedBytes, BrowseError> {
    let mut child = spawn_piped(git_dir, extra_env, args).map_err(BrowseError::internal)?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| BrowseError::internal("git stdout unavailable"))?;
    let mut chunk = [0u8; 64 * 1024];
    let mut data: Vec<u8> = Vec::with_capacity(cap.min(64 * 1024));
    let mut total = 0usize;
    loop {
        let n = stdout
            .read(&mut chunk)
            .map_err(|e| BrowseError::internal(format!("read git output: {e}")))?;
        if n == 0 {
            break;
        }
        if total + n > cap {
            let keep = cap.saturating_sub(total);
            data.extend_from_slice(&chunk[..keep]);
            kill_wait(child);
            return Ok(CappedBytes {
                data,
                truncated: true,
            });
        }
        data.extend_from_slice(&chunk[..n]);
        total += n;
    }
    let status = child
        .wait()
        .map_err(|e| BrowseError::internal(format!("git wait: {e}")))?;
    if !status.success() {
        return Err(BrowseError::internal(format!(
            "git {} exited {}",
            args.first().map(String::as_str).unwrap_or("?"),
            status.code().unwrap_or(-1)
        )));
    }
    Ok(CappedBytes {
        data,
        truncated: false,
    })
}

/// `git cat-file -t <spec>` -> trimmed type name, or an error.
fn cat_file_type(git_dir: &str, extra_env: &[String], spec: &str) -> Result<String, BrowseError> {
    let out = run(
        git_dir,
        extra_env,
        &["cat-file".into(), "-t".into(), spec.into()],
    )
    .map_err(BrowseError::internal)?;
    if out.code != 0 {
        return Err(BrowseError::not_found(format!("object {spec:?} not found")));
    }
    Ok(out.stdout_lossy().trim().to_string())
}

/// Single-fork `git cat-file --batch` blob reader: resolves object type, exact
/// size, and up to `cap` raw bytes in one subprocess (replacing 3 separate
/// `cat-file -t` / `-s` / `blob` forks).
struct BatchBlob {
    oid: String,
    size: u64,
    data: Vec<u8>,
    truncated: bool,
}

fn cat_file_batch_blob(
    git_dir: &str,
    extra_env: &[String],
    spec: &str,
    path: &str,
    cap: usize,
) -> Result<BatchBlob, BrowseError> {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::process::Stdio;

    let mut cmd = std::process::Command::new("git");
    cmd.args(["--git-dir", git_dir, "cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    apply_env(&mut cmd, extra_env);
    if extra_env.is_empty() && !git_dir.is_empty() {
        apply_isolated_git_env(&mut cmd, extra_env);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| BrowseError::internal(format!("spawn git cat-file --batch: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(spec.as_bytes());
        let _ = stdin.write_all(b"\n");
    }

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| BrowseError::internal("missing stdout on git cat-file --batch"))?;
    let mut reader = BufReader::new(stdout);
    let mut header = String::new();
    let n = reader
        .read_line(&mut header)
        .map_err(|e| BrowseError::internal(format!("read cat-file header: {e}")))?;
    if n == 0 {
        kill_wait(child);
        return Err(BrowseError::not_found(format!("object {spec:?} not found")));
    }
    let header_trimmed = header.trim_end_matches(['\r', '\n']);
    let parts: Vec<&str> = header_trimmed.split_whitespace().collect();
    if parts.len() < 3 || parts.last() == Some(&"missing") {
        kill_wait(child);
        return Err(BrowseError::not_found(format!("object {spec:?} not found")));
    }
    let obj_oid = parts[0].to_string();
    let obj_type = parts[1];
    if obj_type != "blob" {
        kill_wait(child);
        return Err(BrowseError::not_found(format!(
            "path {path:?} is a {obj_type}, not a file"
        )));
    }
    let size: u64 = parts[2]
        .parse()
        .map_err(|e| BrowseError::internal(format!("invalid blob size: {e}")))?;
    let truncated = size > cap as u64;
    let to_read = if truncated { cap } else { size as usize };
    let mut data = Vec::with_capacity(to_read.min(64 * 1024));
    reader
        .take(to_read as u64)
        .read_to_end(&mut data)
        .map_err(|e| BrowseError::internal(format!("read cat-file blob: {e}")))?;
    if truncated {
        kill_wait(child);
    } else {
        let _ = child.wait();
    }
    Ok(BatchBlob {
        oid: obj_oid,
        size,
        data,
        truncated,
    })
}

/// List one tree with `ls-tree -l -z` (or `-r -t -l -z` when `req.recursive`),
/// NUL-delimited and raw-path safe. Accepts commit revisions or raw tree OIDs.
pub fn list_tree(
    git_dir: &str,
    extra_env: &[String],
    req: &ListTreeRequest,
) -> Result<ListTreeResponse, BrowseError> {
    let path = validate_rel_path(&req.path, true)?;
    let oid = match resolve_commit_oid(git_dir, extra_env, &req.rev) {
        Ok(commit_oid) => commit_oid,
        Err(_) => resolve_tree_oid(git_dir, extra_env, &req.rev)?,
    };
    let tree_spec = if path.is_empty() {
        oid.clone()
    } else {
        let spec = format!("{oid}:{path}");
        let kind = cat_file_type(git_dir, extra_env, &spec)?;
        if kind != "tree" {
            return Err(BrowseError::not_found(format!(
                "path {path:?} is a {kind}, not a directory"
            )));
        }
        spec
    };

    let mut args = vec!["ls-tree".to_string()];
    if req.recursive {
        args.push("-r".to_string());
        args.push("-t".to_string());
    }
    args.push("-l".to_string());
    args.push("-z".to_string());
    args.push(tree_spec);

    let out = run(git_dir, extra_env, &args).map_err(BrowseError::internal)?;
    if out.code != 0 {
        return Err(BrowseError::internal(out.stderr_lossy()));
    }

    let mut entries: Vec<TreeEntry> = Vec::new();
    for record in out.stdout.split(|b| *b == 0) {
        if record.is_empty() {
            continue;
        }
        // `ls-tree -l -z`: `<mode> <type> <oid> <size-padded>\t<raw-path>`.
        // Everything after the FIRST tab is the raw path (filenames may contain
        // tabs); with `-z` no C-style quoting is applied.
        let text = String::from_utf8_lossy(record);
        let Some((left, raw_name)) = text.split_once('\t') else {
            return Err(BrowseError::internal(format!(
                "malformed ls-tree record: {text:?}"
            )));
        };
        let mut fields = left.split_whitespace();
        let mode = fields.next().unwrap_or("").to_string();
        let obj_type = fields.next().unwrap_or("");
        let obj_oid = fields.next().unwrap_or("").to_string();
        let size_field = fields.next().unwrap_or("-");
        let size = size_field.parse::<u64>().unwrap_or(0);
        let entry_rel = raw_name.to_string();
        let full_path = if path.is_empty() {
            entry_rel.clone()
        } else {
            format!("{path}/{entry_rel}")
        };
        let name = entry_rel
            .rsplit('/')
            .next()
            .unwrap_or(&entry_rel)
            .to_string();
        let kind = if mode == "120000" {
            TreeEntryKind::Symlink {}
        } else {
            match obj_type {
                "tree" => TreeEntryKind::Tree {},
                "commit" => TreeEntryKind::Submodule {},
                "blob" => TreeEntryKind::Blob {},
                _ => TreeEntryKind::Blob {},
            }
        };
        entries.push(TreeEntry {
            name,
            path: full_path,
            kind,
            mode,
            oid: obj_oid,
            size,
        });
    }

    // Non-recursive: directories first, then name. Recursive: full path order.
    if req.recursive {
        entries.sort_by(|a, b| a.path.cmp(&b.path));
    } else {
        entries.sort_by(|a, b| {
            let a_tree = matches!(a.kind, TreeEntryKind::Tree {});
            let b_tree = matches!(b.kind, TreeEntryKind::Tree {});
            b_tree.cmp(&a_tree).then_with(|| a.name.cmp(&b.name))
        });
    }

    let max_entries: usize = if req.recursive { 10_000 } else { 2000 };
    let truncated_at = if entries.len() > max_entries {
        Some(max_entries)
    } else {
        None
    };
    entries.truncate(max_entries);

    Ok(ListTreeResponse {
        rev: req.rev.clone(),
        resolved_oid: oid,
        path,
        entries,
        truncated_at,
    })
}

/// Read a size-bounded, binary-aware blob preview.
pub fn read_blob_preview(
    git_dir: &str,
    extra_env: &[String],
    req: &ReadBlobPreviewRequest,
) -> Result<ReadBlobPreviewResponse, BrowseError> {
    let path = validate_rel_path(&req.path, false)?;
    let cap = req.max_bytes.clamp(1, 1_048_576);
    let oid = resolve_commit_oid(git_dir, extra_env, &req.rev)?;
    let spec = format!("{oid}:{path}");
    let batch = cat_file_batch_blob(git_dir, extra_env, &spec, &path, cap)?;
    let size = batch.size;
    let data = batch.data;

    // NUL is an unambiguous binary marker. Otherwise validate UTF-8, trimming
    // up to 3 trailing bytes that may be the head of a cut multi-byte char.
    let has_nul = data.contains(&0);
    let mut valid_len = data.len();
    if !has_nul {
        if batch.truncated {
            let mut trimmed = 0usize;
            while trimmed < 3 && std::str::from_utf8(&data[..valid_len]).is_err() {
                valid_len -= 1;
                trimmed += 1;
            }
        }
        if std::str::from_utf8(&data[..valid_len]).is_err() {
            return Ok(ReadBlobPreviewResponse {
                rev: req.rev.clone(),
                resolved_oid: oid,
                path,
                size,
                payload: BlobPayload::Binary {},
            });
        }
    } else {
        return Ok(ReadBlobPreviewResponse {
            rev: req.rev.clone(),
            resolved_oid: oid,
            path,
            size,
            payload: BlobPayload::Binary {},
        });
    }

    let text = String::from_utf8(data[..valid_len].to_vec())
        .map_err(|e| BrowseError::internal(format!("blob UTF-8 conversion: {e}")))?;
    let truncated_at = if batch.truncated {
        Some(cap as u64)
    } else {
        None
    };
    Ok(ReadBlobPreviewResponse {
        rev: req.rev.clone(),
        resolved_oid: oid,
        path,
        size,
        payload: BlobPayload::Text { text, truncated_at },
    })
}

/// Read a size-bounded raw Git blob as standard base64 by OID or `(rev, path)` (#19).
pub fn read_git_blob(
    git_dir: &str,
    extra_env: &[String],
    req: &graft_core::wire::ReadGitBlobRequest,
) -> Result<graft_core::wire::ReadGitBlobResponse, BrowseError> {
    let cap = req.max_bytes.clamp(1, 4 * 1024 * 1024);
    let batch = match &req.lookup {
        graft_core::wire::BlobLookup::Oid { oid } => {
            if oid.len() != 40 || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(BrowseError::bad_request(
                    "invalid blob sha: expected 40 hex chars",
                ));
            }
            cat_file_batch_blob(git_dir, extra_env, oid, oid, cap)?
        }
        graft_core::wire::BlobLookup::Path { rev, path } => {
            let clean = validate_rel_path(path, false)?;
            let commit_oid = resolve_commit_oid(git_dir, extra_env, rev)?;
            let spec = format!("{commit_oid}:{clean}");
            cat_file_batch_blob(git_dir, extra_env, &spec, &clean, cap)?
        }
    };
    let content_base64 = if batch.truncated {
        String::new()
    } else {
        graft_core::wire::encode_base64(&batch.data)
    };
    Ok(graft_core::wire::ReadGitBlobResponse {
        oid: batch.oid,
        size: batch.size,
        content_base64,
        truncated: batch.truncated,
    })
}

/// Paginated commit log. Requests `limit + 1` rows to detect a next page.
pub fn list_commits(
    git_dir: &str,
    extra_env: &[String],
    req: &ListCommitsRequest,
) -> Result<ListCommitsResponse, BrowseError> {
    let path = validate_rel_path(&req.path, true)?;
    let limit = req.limit.clamp(1, 100);
    let skip = req.skip;
    let oid = resolve_commit_oid(git_dir, extra_env, &req.rev)?;
    let exclude_arg = if req.exclude.trim().is_empty() {
        None
    } else {
        let ex_oid = resolve_commit_oid(git_dir, extra_env, req.exclude.trim())?;
        Some(format!("^{ex_oid}"))
    };

    // Git `%xNN` escapes emit the unit/record separators; the record
    // separator (`%x1e`) is what lets multi-line commit bodies stay bounded to
    // their own record when parsing.
    let format = "%H%x1f%h%x1f%P%x1f%an%x1f%ae%x1f%aI%x1f%s%x1f%b%x1e";
    let mut args: Vec<String> = vec![
        "log".into(),
        format!("--format={format}"),
        format!("--skip={skip}"),
        format!("-n{}", limit + 1),
        oid,
    ];
    if let Some(ex) = exclude_arg {
        args.push(ex);
    }
    if !path.is_empty() {
        args.push("--".into());
        args.push(path.clone());
    }
    let out = run(git_dir, extra_env, &args).map_err(BrowseError::internal)?;
    if out.code != 0 {
        return Err(BrowseError::internal(out.stderr_lossy()));
    }

    let raw = String::from_utf8_lossy(&out.stdout);
    let mut commits: Vec<CommitSummary> = Vec::new();
    for record in raw.split('\x1e') {
        // git appends a newline after the final `%x1e`; it lands at the start
        // of the next split chunk.
        let record = record.strip_prefix('\n').unwrap_or(record);
        if record.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = record.splitn(8, '\x1f').collect();
        if fields.len() < 8 {
            continue;
        }
        let parents = fields[2]
            .split_whitespace()
            .map(str::to_string)
            .collect::<Vec<_>>();
        commits.push(CommitSummary {
            oid: fields[0].trim().to_string(),
            short_oid: fields[1].trim().to_string(),
            subject: fields[6].to_string(),
            body: fields[7].trim().to_string(),
            author_name: fields[3].to_string(),
            author_email: fields[4].to_string(),
            authored_at: fields[5].trim().to_string(),
            parents,
        });
    }

    let next_skip = if commits.len() > limit {
        commits.truncate(limit);
        Some(skip + limit)
    } else {
        None
    };
    Ok(ListCommitsResponse {
        rev: req.rev.clone(),
        commits,
        next_skip,
    })
}

/// Bounded unified patch for a base..head range, or the root commit diff when
/// `base` is empty.
pub fn patch_diff(
    git_dir: &str,
    extra_env: &[String],
    req: &PatchDiffRequest,
) -> Result<PatchDiffResponse, BrowseError> {
    validate_rev(&req.head)?;
    let head = req.head.clone();
    let base = if req.base.is_empty() {
        String::new()
    } else {
        validate_rev(&req.base)?;
        req.base.clone()
    };
    let cap = if req.max_bytes == 0 {
        524_288
    } else {
        req.max_bytes.clamp(1, 1_048_576)
    };

    let head_oid = resolve_commit_oid(git_dir, extra_env, &head)?;
    let base_oid = if base.is_empty() {
        String::new()
    } else {
        resolve_commit_oid(git_dir, extra_env, &base)?
    };

    let base_rev = if base_oid.is_empty() {
        EMPTY_TREE_OID.to_string()
    } else {
        base_oid
    };
    let args: Vec<String> = vec![
        "-c".into(),
        "core.quotePath=false".into(),
        "diff".into(),
        "--no-color".into(),
        "--end-of-options".into(),
        base_rev,
        head_oid,
    ];

    let capped = run_capped(git_dir, extra_env, &args, cap)?;
    // Trim any cut multi-byte UTF-8 sequence at the cap to a char boundary.
    let end = match std::str::from_utf8(&capped.data) {
        Ok(_) => capped.data.len(),
        Err(e) => e.valid_up_to(),
    };
    let diff = String::from_utf8_lossy(&capped.data[..end]).into_owned();
    let files_changed = diff
        .lines()
        .filter(|line| line.starts_with("diff --git "))
        .count();
    let truncated_at = if capped.truncated { Some(cap) } else { None };
    Ok(PatchDiffResponse {
        base: req.base.clone(),
        head: req.head.clone(),
        diff,
        files_changed,
        truncated_at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    #[test]
    fn ref_in_want_policy_matches_issue_12_version_matrix() {
        assert_eq!(
            ref_in_want_policy_for_git_version("git version 2.52.0"),
            RefInWantPolicy::DisabledForBuggyGit {}
        );
        assert_eq!(
            ref_in_want_policy_for_git_version("git version 2.52.1"),
            RefInWantPolicy::Enabled {}
        );
        assert_eq!(
            ref_in_want_policy_for_git_version("git version 2.53.0"),
            RefInWantPolicy::Enabled {}
        );
        assert_eq!(
            ref_in_want_policy_for_git_version("invalid"),
            RefInWantPolicy::DisabledForBuggyGit {}
        );
    }

    #[test]
    fn ref_in_want_policy_boundaries_and_bool_strings() {
        // Pre-feature / too old fails closed.
        assert_eq!(
            ref_in_want_policy_for_git_version("git version 2.21.9"),
            RefInWantPolicy::DisabledForBuggyGit {}
        );
        // Feature-era non-buggy releases are enabled.
        assert_eq!(
            ref_in_want_policy_for_git_version("git version 2.22.0"),
            RefInWantPolicy::Enabled {}
        );
        assert_eq!(
            ref_in_want_policy_for_git_version("git version 2.50.2"),
            RefInWantPolicy::Enabled {}
        );
        // Release candidates and extra suffixes still parse.
        assert_eq!(
            ref_in_want_policy_for_git_version("git version 2.52.0-rc0"),
            RefInWantPolicy::DisabledForBuggyGit {}
        );
        assert_eq!(
            RefInWantPolicy::DisabledForBuggyGit {}.as_git_bool(),
            "false"
        );
        assert_eq!(RefInWantPolicy::Enabled {}.as_git_bool(), "true");
    }

    fn mk_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!(
            "graft-gitexec-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    /// Re-exec `test_name` in a child process with GRAFT_ALLOW_LOCAL_UPSTREAM=1
    /// (edition 2024 forbids `env::set_var` in-process under `forbid(unsafe_code)`).
    /// Returns true when the current process should run the test body.
    fn require_local_upstream_opt_in(test_name: &str) -> bool {
        if std::env::var_os("GRAFT_ALLOW_LOCAL_UPSTREAM").is_some() {
            return true;
        }
        let exe = std::env::current_exe().expect("current test exe");
        let out = Command::new(exe)
            .arg("--exact")
            .arg(test_name)
            .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
            .output()
            .expect("spawn child test");
        assert!(
            out.status.success(),
            "child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        false
    }

    /// Spawn a one-shot local HTTP listener that records whether it was hit,
    /// consumes one request, and replies with `response`.
    fn one_shot_http_server(
        response: impl Into<Vec<u8>> + Send + 'static,
    ) -> (
        u16,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let hit = std::sync::Arc::new(AtomicBool::new(false));
        let flag = std::sync::Arc::clone(&hit);
        let response = response.into();
        let handle = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_millis(800);
            while Instant::now() < deadline {
                if let Ok((mut conn, _)) = listener.accept() {
                    flag.store(true, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let _ = conn.read(&mut buf);
                    let _ = conn.write_all(&response);
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        (port, hit, handle)
    }

    #[test]
    fn clean_stale_locks_removes_old_lock_and_preserves_fresh_lock() {
        let dir = mk_tmp("locks");
        let shallow = dir.join("shallow.lock");
        fs::write(&shallow, b"dead").unwrap();
        assert!(clean_stale_locks(dir.to_str().unwrap(), Duration::from_secs(60)).is_empty());
        assert!(shallow.exists());

        let removed = clean_stale_locks(dir.to_str().unwrap(), Duration::ZERO);
        assert_eq!(removed, vec!["shallow.lock".to_string()]);
        assert!(!shallow.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_pr_refs_bisect_aborts_on_systemic_error_without_amplifying() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::fetch_pr_refs_bisect_aborts_on_systemic_error_without_amplifying",
        ) {
            return;
        }
        let dir = mk_tmp("systemic");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        // Force a systemic connection error against an unreachable HTTP
        // upstream (non-HTTP transports are rejected by the upstream policy).
        let bad_remote = "http://127.0.0.1:1/does-not-exist.git";
        let warnings = fetch_pr_refs_bisect(bare.to_str().unwrap(), bad_remote, 0, &[1, 2, 3, 4]);
        assert_eq!(
            warnings.len(),
            1,
            "must abort on systemic error: {warnings:?}"
        );
        assert!(
            warnings[0].contains("systemic error across 4 PRs"),
            "unexpected warning: {}",
            warnings[0]
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fetch_pr_refs_bisect_isolates_missing_pr_ref_with_nonempty_detail() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::fetch_pr_refs_bisect_isolates_missing_pr_ref_with_nonempty_detail",
        ) {
            return;
        }
        let dir = mk_tmp("bisect");
        let upstream = dir.join("upstream.git");
        let local = dir.join("local.git");
        init_bare(upstream.to_str().unwrap(), "main", "", "").unwrap();
        init_bare(local.to_str().unwrap(), "main", "", "").unwrap();
        let tree = write_blob_tree(upstream.to_str().unwrap());
        let commit = commit_tree(
            upstream.to_str().unwrap(),
            &tree,
            "",
            "t",
            "t@example.com",
            "init",
            &[],
        )
        .unwrap();
        update_ref(upstream.to_str().unwrap(), "refs/pull/10/head", &commit, "").unwrap();
        update_ref(upstream.to_str().unwrap(), "refs/pull/30/head", &commit, "").unwrap();

        let warnings = fetch_pr_refs_bisect(
            local.to_str().unwrap(),
            upstream.to_str().unwrap(),
            0,
            &[10, 20, 30],
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with("PR #20 fetch failed: "),
            "{warnings:?}"
        );
        assert!(
            warnings[0].len() > "PR #20 fetch failed: ".len(),
            "error detail must never be empty: {}",
            warnings[0]
        );
        assert!(
            resolve_ref(local.to_str().unwrap(), &[], "refs/graft/upstream-pr/10")
                .unwrap()
                .1
        );
        assert!(
            resolve_ref(local.to_str().unwrap(), &[], "refs/graft/upstream-pr/30")
                .unwrap()
                .1
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_dangling_shallow_entries_removes_missing_oid_and_keeps_live_commit() {
        let dir = mk_tmp("shallow-prune");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let tree = write_blob_tree(bare.to_str().unwrap());
        let live = commit_tree(
            bare.to_str().unwrap(),
            &tree,
            "",
            "t",
            "t@example.com",
            "init",
            &[],
        )
        .unwrap();
        let missing = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let shallow = bare.join("shallow");
        fs::write(&shallow, format!("{live}\n{missing}\n")).unwrap();

        let dropped = prune_dangling_shallow_entries(bare.to_str().unwrap());
        assert_eq!(dropped, 1);
        assert_eq!(fs::read_to_string(&shallow).unwrap(), format!("{live}\n"));
        assert_eq!(prune_dangling_shallow_entries(bare.to_str().unwrap()), 0);

        // Non-commit (tree) OID + malformed line + missing OID are all pruned in one batch.
        fs::write(&shallow, format!("{tree}\nnot-an-oid\n{missing}\n")).unwrap();
        assert_eq!(prune_dangling_shallow_entries(bare.to_str().unwrap()), 3);
        assert!(!shallow.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_delete_refs_and_read_blobs_by_oids() {
        let dir = mk_tmp("batch-refs-blobs");
        let bare = dir.join("repo.git");
        let bare_s = bare.to_str().unwrap();
        init_bare(bare_s, "main", "", "").unwrap();
        let b1 = hash_object(bare_s, b"hello\nworld\0binary").unwrap();
        let b2 = hash_object(bare_s, b"{\"cob\":2}").unwrap();
        let tree = write_blob_tree(bare_s);
        let commit = commit_tree(bare_s, &tree, "", "t", "t@example.com", "c", &[]).unwrap();
        update_ref(bare_s, "refs/graft/upstream-pr/1", &commit, "").unwrap();
        update_ref(bare_s, "refs/graft/upstream-pr/2", &commit, "").unwrap();

        let missing = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
        let blobs = read_blobs_by_oids(bare_s, &[&b1, missing, &commit, "bad-oid", &b2]).unwrap();
        assert_eq!(blobs.len(), 5);
        assert_eq!(
            blobs[0].as_deref(),
            Some(b"hello\nworld\0binary".as_slice())
        );
        assert_eq!(blobs[1], None);
        assert_eq!(blobs[2], None);
        assert_eq!(blobs[3], None);
        assert_eq!(blobs[4].as_deref(), Some(b"{\"cob\":2}".as_slice()));

        assert_eq!(
            delete_refs_batch(
                bare_s,
                &[
                    "refs/graft/upstream-pr/1",
                    "refs/graft/upstream-pr/2",
                    "refs/graft/upstream-pr/999",
                ]
            )
            .unwrap(),
            3
        );
        assert!(
            list_refs_by_prefix(bare_s, "refs/graft/upstream-pr/")
                .unwrap()
                .is_empty()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_with_stdin_streams_above_pipe_buffer_without_deadlock() {
        let dir = mk_tmp("pipe-buf");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let blob = run_with_stdin(
            bare.to_str().unwrap(),
            &[],
            &["hash-object".into(), "-w".into(), "--stdin".into()],
            Some(b"payload\n"),
        )
        .unwrap()
        .stdout_lossy()
        .trim()
        .to_string();
        // 6,000 OID lines (~246 KiB stdin, ~336 KiB stdout) far exceed Linux's
        // 64 KiB pipe buffer and deadlocked synchronously before concurrent I/O.
        let count = 6_000usize;
        let stdin_buf = vec![blob.as_str(); count].join("\n") + "\n";
        let out = run_with_stdin(
            bare.to_str().unwrap(),
            &[],
            &["cat-file".into(), "--batch-check".into()],
            Some(stdin_buf.as_bytes()),
        )
        .unwrap();
        assert_eq!(out.code, 0, "stderr={}", out.stderr_lossy());
        let lines = out.stdout_lossy().lines().filter(|l| !l.is_empty()).count();
        assert_eq!(lines, count);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_command_with_timeout_kills_hung_process_promptly() {
        let dir = mk_tmp("timeout");
        let pid_file = dir.join("pid");
        let mut cmd = Command::new("sh");
        cmd.arg("-c")
            .arg("echo $$ > \"$1\"; exec sleep 5")
            .arg("sh")
            .arg(&pid_file);
        let started = Instant::now();
        let err = run_command_with_timeout(cmd, None, Duration::from_millis(100), "git")
            .expect_err("sleep 5 must time out after 100ms");
        assert!(err.contains("timed out"), "unexpected error: {err}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "timeout took too long: {:?}",
            started.elapsed()
        );
        let pid: u32 = fs::read_to_string(&pid_file)
            .expect("child should record its pid before sleeping")
            .trim()
            .parse()
            .expect("pid should parse");
        assert!(
            !process_alive(pid),
            "timed-out child pid {pid} must be killed and reaped"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn run_command_with_timeout_drains_stdout_over_pipe_buffer() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("head -c 262144 /dev/zero | base64");
        let out = run_command_with_timeout(cmd, None, Duration::from_secs(5), "git")
            .expect("large stdout must complete without deadlock");
        assert!(out.status.success(), "status={:?}", out.status);
        assert!(
            out.stdout.len() > 128 * 1024,
            "expected >128 KiB stdout, got {} bytes",
            out.stdout.len()
        );
    }

    fn process_alive(pid: u32) -> bool {
        let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
            return false;
        };
        let Some(pos) = stat.rfind(')') else {
            return false;
        };
        !matches!(
            stat.as_bytes().get(pos + 2).copied(),
            Some(b'Z') | Some(b'X')
        )
    }

    #[test]
    fn run_command_with_timeout_kills_grandchild_and_bounds_pipe_drain() {
        assert_eq!(
            parse_timeout_secs(Some("18446744073709551615"), 180, MAX_TIMEOUT_SECS),
            MAX_TIMEOUT_SECS
        );
        for (name, script, timeout_ms) in [
            ("grandchild-live", "sleep 5 & echo $! > \"$1\"; wait", 100),
            (
                "grandchild-after-exit",
                "sleep 5 & echo $! > \"$1\"; exit 0",
                150,
            ),
            (
                "closed-pipes-hung",
                "exec >/dev/null 2>&1; sleep 5 & echo $! > \"$1\"; wait",
                150,
            ),
        ] {
            let dir = mk_tmp(name);
            let pid_file = dir.join("pid");
            let mut cmd = Command::new("sh");
            cmd.arg("-c").arg(script).arg("sh").arg(&pid_file);
            let started = Instant::now();
            let err = run_command_with_timeout(cmd, None, Duration::from_millis(timeout_ms), "git")
                .expect_err("grandchild or hung leader must time out");
            assert!(err.contains("timeout"), "{name}: unexpected error: {err}");
            assert!(
                started.elapsed() < Duration::from_secs(1),
                "{name}: too slow"
            );
            let gpid: u32 = fs::read_to_string(&pid_file)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let deadline = Instant::now() + Duration::from_millis(500);
            while process_alive(gpid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!process_alive(gpid), "{name}: grandchild {gpid} survived");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn update_ref_zero_old_oid_cas_rejects_existing_and_never_clobbers() {
        let dir = mk_tmp("cas-zero");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let tree = write_blob_tree(bare.to_str().unwrap());
        let first = commit_tree(
            bare.to_str().unwrap(),
            &tree,
            "",
            "t",
            "t@example.com",
            "first",
            &[],
        )
        .unwrap();
        let second = commit_tree(
            bare.to_str().unwrap(),
            &tree,
            &first,
            "t",
            "t@example.com",
            "second",
            &[],
        )
        .unwrap();
        update_ref(bare.to_str().unwrap(), "refs/heads/main", &first, "").unwrap();

        // Observed absent ref (zero OID) must fail once another commit exists
        // and leave the concurrent commit untouched.
        let err = update_ref(bare.to_str().unwrap(), "refs/heads/main", &second, ZERO_OID)
            .expect_err("zero-old CAS must reject an existing ref");
        assert!(
            err.contains("already exists") || err.contains("cannot lock ref"),
            "unexpected error: {err}"
        );
        let (oid, found) = resolve_ref(bare.to_str().unwrap(), &[], "refs/heads/main").unwrap();
        assert!(found);
        assert_eq!(oid, first, "existing ref must be preserved on CAS conflict");

        // Zero-old CAS succeeds when the ref truly is absent.
        update_ref(
            bare.to_str().unwrap(),
            "refs/heads/other",
            &second,
            ZERO_OID,
        )
        .unwrap();
        let (oid2, found2) = resolve_ref(bare.to_str().unwrap(), &[], "refs/heads/other").unwrap();
        assert!(found2);
        assert_eq!(oid2, second);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cruft_repack_cooldown_honors_stamp_and_pack_trigger() {
        let dir = mk_tmp("cruft-cooldown");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let tree = write_blob_tree(bare.to_str().unwrap());
        let commit = commit_tree(
            bare.to_str().unwrap(),
            &tree,
            "",
            "t",
            "t@example.com",
            "c1",
            &[],
        )
        .unwrap();
        update_ref(bare.to_str().unwrap(), "refs/heads/main", &commit, "").unwrap();
        must_run(
            bare.to_str().unwrap(),
            &[],
            &["repack".into(), "-a".into(), "-d".into()],
        )
        .unwrap();
        let bdir = bare.to_str().unwrap();
        let six_h = std::time::Duration::from_secs(21_600);

        // Over threshold, no stamp -> due.
        assert!(cruft_repack_due_with(bdir, 1, 0, six_h, 8));
        // Below threshold -> not due even without stamp.
        assert!(!cruft_repack_due_with(bdir, 1, u64::MAX, six_h, 8));
        // Stamp freshly written -> not due within cooldown when packs < trigger.
        fs::write(bare.join(CRUFT_REPACK_STAMP), b"").unwrap();
        assert!(!cruft_repack_due_with(bdir, 2, 0, six_h, 8));
        // Pack count reaching trigger overrides cooldown.
        assert!(cruft_repack_due_with(bdir, 8, 0, six_h, 8));
        // Zero interval overrides cooldown immediately.
        assert!(cruft_repack_due_with(
            bdir,
            2,
            0,
            std::time::Duration::ZERO,
            8
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn remote_url_option_injection_is_rejected_before_git_spawn() {
        let dir = mk_tmp("remote-inject");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let git_dir = bare.to_str().unwrap();
        let marker = dir.join("pwned");
        let bad = format!("--upload-pack=sh -c 'touch {}'", marker.display());

        assert!(ls_remote_heads(&bad).is_err());
        assert!(ls_remote_heads_and_prs(&bad, &[1]).is_err());
        assert!(fetch_peer_head(git_dir, &bad, "main", "refs/graft/peer-heads/t").is_err());
        assert!(fetch_peer_cobs(git_dir, &bad).is_err());
        assert!(
            push_upstream(
                git_dir,
                &bad,
                "refs/heads/feat",
                "refs/heads/feat",
                "main",
                UpstreamPushPolicy::FeatureBranchOnly {},
            )
            .is_err()
        );
        let warnings = fetch_pr_refs_bisect(git_dir, &bad, 0, &[1, 2]);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("invalid remote url"), "{warnings:?}");
        assert!(
            !marker.exists(),
            "git must never be invoked with option-like remote"
        );

        for bad_remote in ["ext::sh -c id", "fd::0", "-c core.sshCommand=sh"] {
            assert!(ls_remote_heads(bad_remote).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revision_option_injection_is_rejected_before_git_spawn() {
        let dir = mk_tmp("rev-inject");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let git_dir = bare.to_str().unwrap();
        let marker = dir.join("overwritten");
        let bad = format!("--output={}", marker.display());

        assert!(commit_info(git_dir, &[], &bad).is_err());
        assert!(resolve_ref(git_dir, &[], &bad).is_err());
        assert!(merge_base(git_dir, &[], &bad, "HEAD").is_err());
        assert!(diff_stat(git_dir, &[], "", &bad).is_err());
        assert!(is_ancestor(git_dir, &bad, "HEAD").is_err());
        assert!(resolve_ref(git_dir, &[], "main..other").is_err());
        assert!(commit_info(git_dir, &[], "main\n").is_err());
        assert!(!marker.exists(), "option injection must not create files");
        let _ = fs::remove_dir_all(&dir);
    }

    fn git_in(dir: &Path, args: &[&str]) -> String {
        let out = Command::new("git")
            .current_dir(dir)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("LC_ALL", "C")
            .args(args)
            .output()
            .expect("git spawn");
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    }

    fn work_repo(label: &str) -> (PathBuf, PathBuf) {
        let root = mk_tmp(label);
        let work = root.join("work");
        fs::create_dir_all(&work).unwrap();
        git_in(&work, &["init", "-b", "main"]);
        git_in(&work, &["config", "user.name", "Test"]);
        git_in(&work, &["config", "user.email", "test@example.com"]);
        (root, work)
    }

    fn base_params<'a>(git_dir: &'a str, base: &'a str, head: &'a str) -> QuarantineScanParams<'a> {
        QuarantineScanParams {
            git_dir,
            extra_env: &[],
            base,
            head,
            privacy_literals: &[],
            reject_ai_trailer: false,
            max_blob_bytes: 4 << 20,
            max_scan_bytes: 16 << 20,
            custom_rules: &[],
            exclude_globs: &[],
        }
    }

    #[test]
    fn quarantine_scan_dereferences_lfs_pointer_and_fails_closed() {
        let (root, work) = work_repo("scan-lfs");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        let lfs_repo = root.join("dp-lfs").join("o").join("r");
        fs::create_dir_all(&lfs_repo).unwrap();
        let secret = format!("lfs-payload ghp_{}", "Z".repeat(36));
        let secret_oid = hex_encode(&Sha256::digest(secret.as_bytes()));
        let secret_path = lfs_repo.join(&secret_oid[..2]).join(&secret_oid);
        fs::create_dir_all(secret_path.parent().unwrap()).unwrap();
        fs::write(&secret_path, secret.as_bytes()).unwrap();

        git_in(&work, &["checkout", "-b", "lfs-secret", &base]);
        fs::write(
            work.join("assets.bin"),
            format!(
                "version https://git-lfs.github.com/spec/v1\noid sha256:{secret_oid}\nsize {}\n",
                secret.len()
            ),
        )
        .unwrap();
        git_in(&work, &["add", "assets.bin"]);
        git_in(&work, &["commit", "-m", "add lfs pointer"]);
        let secret_head = git_in(&work, &["rev-parse", "HEAD"]);

        git_in(&work, &["checkout", "-b", "lfs-ext", &base]);
        fs::write(
            work.join("assets.bin"),
            format!(
                "version https://git-lfs.github.com/spec/v1\noid sha256:{secret_oid}\nsize {}\next-0-foo bar\n",
                secret.len()
            ),
        )
        .unwrap();
        git_in(&work, &["add", "assets.bin"]);
        git_in(&work, &["commit", "-m", "add ext lfs pointer"]);
        let ext_head = git_in(&work, &["rev-parse", "HEAD"]);

        let missing_oid = "e".repeat(64);
        git_in(&work, &["checkout", "-b", "lfs-missing", &base]);
        fs::write(
            work.join("assets.bin"),
            format!(
                "version https://git-lfs.github.com/spec/v1\noid sha256:{missing_oid}\nsize 10\n"
            ),
        )
        .unwrap();
        git_in(&work, &["add", "assets.bin"]);
        git_in(&work, &["commit", "-m", "add missing lfs pointer"]);
        let missing_head = git_in(&work, &["rev-parse", "HEAD"]);

        let mut variant_heads: Vec<(&str, String)> = Vec::new();
        let pointer_body = format!("oid sha256:{secret_oid}\nsize {}\n", secret.len());
        for (branch, prefix) in [
            ("lfs-hawser", "version https://hawser.github.com/spec/v1\n"),
            ("lfs-gitmedia", "version http://git-media.io/v/2\n"),
            (
                "lfs-ws",
                "\n\n  version https://git-lfs.github.com/spec/v1\n",
            ),
            (
                "lfs-extfirst",
                "ext-0-foo bar\nversion https://git-lfs.github.com/spec/v1\n",
            ),
            (
                "lfs-vtab",
                "\x0bversion https://git-lfs.github.com/spec/v1\n",
            ),
            (
                "lfs-nbsp",
                "\u{00a0}version https://git-lfs.github.com/spec/v1\n",
            ),
        ] {
            git_in(&work, &["checkout", "-b", branch, &base]);
            fs::write(work.join("assets.bin"), format!("{prefix}{pointer_body}")).unwrap();
            git_in(&work, &["add", "assets.bin"]);
            git_in(&work, &["commit", "-m", branch]);
            variant_heads.push((branch, git_in(&work, &["rev-parse", "HEAD"])));
        }
        git_in(&work, &["checkout", "-b", "lfs-large", &base]);
        fs::write(
            work.join("assets.bin"),
            format!(
                "version https://git-lfs.github.com/spec/v1\n{pointer_body}{}",
                "a".repeat(1100)
            ),
        )
        .unwrap();
        git_in(&work, &["add", "assets.bin"]);
        git_in(&work, &["commit", "-m", "large ordinary file"]);
        let large_head = git_in(&work, &["rev-parse", "HEAD"]);

        let bare = root.join("dp-repos").join("o").join("r").join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_str = bare.to_str().unwrap().to_string();
        must_run(
            &bare_str,
            &[],
            &[
                "fetch".into(),
                work.to_str().unwrap().into(),
                "main".into(),
                "lfs-secret".into(),
                "lfs-ext".into(),
                "lfs-missing".into(),
                "lfs-hawser".into(),
                "lfs-gitmedia".into(),
                "lfs-ws".into(),
                "lfs-extfirst".into(),
                "lfs-vtab".into(),
                "lfs-nbsp".into(),
                "lfs-large".into(),
            ],
        )
        .unwrap();
        let base_s = must_run(&bare_str, &[], &["rev-parse".into(), base])
            .unwrap()
            .trim()
            .to_string();
        let secret_s = must_run(&bare_str, &[], &["rev-parse".into(), secret_head])
            .unwrap()
            .trim()
            .to_string();
        let ext_s = must_run(&bare_str, &[], &["rev-parse".into(), ext_head])
            .unwrap()
            .trim()
            .to_string();
        let missing_s = must_run(&bare_str, &[], &["rev-parse".into(), missing_head])
            .unwrap()
            .trim()
            .to_string();
        let finding =
            streaming_quarantine_scan(&base_params(&bare_str, &base_s, &secret_s)).unwrap();
        assert!(
            !finding.allowed && finding.code == "privacy_violation",
            "secret inside referenced LFS object must be rejected: {finding:?}"
        );
        assert!(
            finding.paths.iter().any(|p| p == "assets.bin"),
            "finding must name the LFS pointer path: {finding:?}"
        );

        let ext_finding =
            streaming_quarantine_scan(&base_params(&bare_str, &base_s, &ext_s)).unwrap();
        assert!(
            !ext_finding.allowed && ext_finding.code == "privacy_violation",
            "ext- LFS pointer must still dereference and reject the secret object: {ext_finding:?}"
        );
        assert!(
            ext_finding.paths.iter().any(|p| p == "assets.bin"),
            "ext- finding must name the LFS pointer path: {ext_finding:?}"
        );

        let missing_finding =
            streaming_quarantine_scan(&base_params(&bare_str, &base_s, &missing_s)).unwrap();
        assert!(
            !missing_finding.allowed && missing_finding.code == "lfs_object_missing",
            "missing LFS object must fail closed: {missing_finding:?}"
        );

        for (branch, head) in variant_heads {
            let variant_finding =
                streaming_quarantine_scan(&base_params(&bare_str, &base_s, &head)).unwrap();
            assert!(
                !variant_finding.allowed && variant_finding.code == "privacy_violation",
                "{branch} pointer must dereference and reject the secret object: {variant_finding:?}"
            );
        }
        let large_finding =
            streaming_quarantine_scan(&base_params(&bare_str, &base_s, &large_head)).unwrap();
        assert!(
            large_finding.allowed,
            ">= 1024-byte ordinary file must not be misclassified as an LFS pointer: {large_finding:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_scan_catches_transient_commit_and_binary_blob_secrets() {
        let (root, work) = work_repo("scan-blobs");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        // Commit A introduces a secret blob; commit B removes it again so the
        // net base..head diff is empty and only raw blob scanning can catch it.
        git_in(&work, &["checkout", "-b", "transient"]);
        let fake_tok = format!("ghp_{}", "B".repeat(36));
        fs::write(work.join("transient.txt"), format!("{fake_tok}\n")).unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "add secret"]);
        fs::remove_file(work.join("transient.txt")).unwrap();
        git_in(&work, &["add", "-A"]);
        git_in(&work, &["commit", "-m", "remove secret"]);
        let transient_head = git_in(&work, &["rev-parse", "HEAD"]);

        // Binary blob containing a secret behind NUL bytes.
        git_in(&work, &["checkout", "-b", "binary", &base]);
        let binary_tok = format!("ghp_{}", "C".repeat(36));
        let mut bin = vec![0u8, 1, 2, 0, 0xff];
        bin.extend_from_slice(binary_tok.as_bytes());
        bin.extend_from_slice(&[0u8, 3, 4]);
        fs::write(work.join("payload.bin"), &bin).unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "binary secret"]);
        let binary_head = git_in(&work, &["rev-parse", "HEAD"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_str = bare.to_str().unwrap().to_string();
        must_run(
            &bare_str,
            &[],
            &[
                "fetch".into(),
                work.to_str().unwrap().into(),
                "main".into(),
                "transient".into(),
                "binary".into(),
            ],
        )
        .unwrap();
        let base_s = must_run(&bare_str, &[], &["rev-parse".into(), base])
            .unwrap()
            .trim()
            .to_string();
        let transient_s = must_run(&bare_str, &[], &["rev-parse".into(), transient_head])
            .unwrap()
            .trim()
            .to_string();
        let binary_s = must_run(&bare_str, &[], &["rev-parse".into(), binary_head])
            .unwrap()
            .trim()
            .to_string();

        let transient_finding =
            streaming_quarantine_scan(&base_params(&bare_str, &base_s, &transient_s)).unwrap();
        assert!(
            !transient_finding.allowed && transient_finding.code == "privacy_violation",
            "secret added then removed in transient commit must be caught: {transient_finding:?}"
        );
        assert!(
            transient_finding.paths.iter().any(|p| p == "transient.txt"),
            "finding must name transient.txt: {transient_finding:?}"
        );

        let binary_finding =
            streaming_quarantine_scan(&base_params(&bare_str, &base_s, &binary_s)).unwrap();
        assert!(
            !binary_finding.allowed && binary_finding.code == "privacy_violation",
            "secret inside binary blob must be caught: {binary_finding:?}"
        );
        assert!(
            binary_finding.paths.iter().any(|p| p == "payload.bin"),
            "finding must name payload.bin: {binary_finding:?}"
        );

        // Excluded paths skip raw blob content scanning.
        let mut excluded = base_params(&bare_str, &base_s, &binary_s);
        let globs = vec!["payload.bin".to_string()];
        excluded.exclude_globs = &globs;
        let excluded_finding = streaming_quarantine_scan(&excluded).unwrap();
        assert!(
            excluded_finding.allowed,
            "excluded blob path must be skipped by content scan: {excluded_finding:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_scan_catches_header_spoof_inside_hunk_and_root_merge() {
        let (root, work) = work_repo("scan-spoof");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        // Added content starting with "++ b/<token>" renders in a unified diff
        // as a raw "+++ b/<token>" line inside the hunk.
        let fake_tok = format!("ghp_{}", "A".repeat(36));
        git_in(&work, &["checkout", "-b", "side"]);
        fs::write(work.join("spoof.txt"), format!("++ b/{fake_tok}\n")).unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "spoof"]);
        let head = git_in(&work, &["rev-parse", "HEAD"]);
        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_str = bare.to_str().unwrap().to_string();
        // Fetch the work repo objects into the bare repo.
        must_run(
            &bare_str,
            &[],
            &[
                "fetch".into(),
                work.to_str().unwrap().into(),
                "main".into(),
                "side".into(),
            ],
        )
        .unwrap();
        let base_resolved = must_run(&bare_str, &[], &["rev-parse".into(), base.clone()]).unwrap();
        let head_resolved = must_run(&bare_str, &[], &["rev-parse".into(), head.clone()]).unwrap();
        let base_s = base_resolved.trim().to_string();
        let head_s = head_resolved.trim().to_string();
        let finding = streaming_quarantine_scan(&base_params(&bare_str, &base_s, &head_s)).unwrap();
        assert!(
            !finding.allowed && finding.code == "privacy_violation",
            "hunk header-spoof line must be scanned: {finding:?}"
        );
        // Empty base (initial push) still scans the same added content.
        let root_finding = streaming_quarantine_scan(&base_params(&bare_str, "", &head_s)).unwrap();
        assert!(
            !root_finding.allowed && root_finding.code == "privacy_violation",
            "root push must scan merge/initial content: {root_finding:?}"
        );

        // Merge commit pushed to an empty base must not bypass scanning.
        git_in(&work, &["checkout", "main"]);
        fs::write(work.join("other.txt"), "other\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "main move"]);
        git_in(&work, &["merge", "--no-ff", "side", "-m", "merge side"]);
        let merge_oid = git_in(&work, &["rev-parse", "HEAD"]);
        must_run(
            &bare_str,
            &[],
            &["fetch".into(), work.to_str().unwrap().into(), "main".into()],
        )
        .unwrap();
        let merge_resolved = must_run(&bare_str, &[], &["rev-parse".into(), merge_oid]).unwrap();
        let merge_s = merge_resolved.trim().to_string();
        let merge_finding =
            streaming_quarantine_scan(&base_params(&bare_str, "", &merge_s)).unwrap();
        assert!(
            !merge_finding.allowed && merge_finding.code == "privacy_violation",
            "merge commit root push must be scanned against empty tree: {merge_finding:?}"
        );
        let pd = patch_diff(
            &bare_str,
            &[],
            &PatchDiffRequest {
                owner: "o".into(),
                name: "r".into(),
                base: String::new(),
                head: merge_s.clone(),
                max_bytes: 0,
            },
        )
        .unwrap();
        assert!(
            pd.diff.contains("spoof.txt"),
            "root merge patch diff must include merged file: {}",
            pd.diff
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_stat_preserves_newline_and_quoted_filenames() {
        let (root, work) = work_repo("diff-newline");
        fs::write(work.join("a.txt"), "a\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        fs::create_dir_all(work.join(".graft")).unwrap();
        let evil = ".graft/evil\nname.txt";
        fs::write(work.join(evil), "evil\n").unwrap();
        let non_ascii = "na\u{00ef}ve.txt";
        fs::write(work.join(non_ascii), "unicode\n").unwrap();
        git_in(&work, &["add", "-A"]);
        git_in(&work, &["commit", "-m", "evil"]);
        let head = git_in(&work, &["rev-parse", "HEAD"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_str = bare.to_str().unwrap().to_string();
        must_run(
            &bare_str,
            &[],
            &["fetch".into(), work.to_str().unwrap().into(), "main".into()],
        )
        .unwrap();
        let base_s = must_run(&bare_str, &[], &["rev-parse".into(), base])
            .unwrap()
            .trim()
            .to_string();
        let head_s = must_run(&bare_str, &[], &["rev-parse".into(), head])
            .unwrap()
            .trim()
            .to_string();
        let ds = diff_stat(&bare_str, &[], &base_s, &head_s).unwrap();
        assert!(
            ds.all.contains(&evil.to_string()),
            "newline filename must survive -z parsing: {:?}",
            ds.all
        );
        assert!(ds.added.contains(&evil.to_string()));
        assert!(ds.all.contains(&non_ascii.to_string()), "{:?}", ds.all);

        // Rename into a protected path reports both old and new paths.
        git_in(&work, &["mv", "a.txt", ".graft/renamed.txt"]);
        git_in(&work, &["commit", "-m", "rename"]);
        let rename_oid = git_in(&work, &["rev-parse", "HEAD"]);
        must_run(
            &bare_str,
            &[],
            &["fetch".into(), work.to_str().unwrap().into(), "main".into()],
        )
        .unwrap();
        let rename_s = must_run(&bare_str, &[], &["rev-parse".into(), rename_oid])
            .unwrap()
            .trim()
            .to_string();
        let rds = diff_stat(&bare_str, &[], &head_s, &rename_s).unwrap();
        assert!(
            rds.all.contains(&".graft/renamed.txt".to_string())
                && (rds.all.contains(&"a.txt".to_string())
                    || rds.deleted.contains(&"a.txt".to_string())
                    || rds.added.contains(&".graft/renamed.txt".to_string())),
            "rename paths must be preserved: {rds:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn upstream_token_allowlist_only_matches_github_or_configured_hosts() {
        assert!(upstream_token_allowed_for_url("https://github.com/o/r.git"));
        assert!(upstream_token_allowed_for_url(
            "https://api.github.com/o/r.git"
        ));
        assert!(upstream_token_allowed_for_url(
            "https://GITHUB.COM:443/o/r.git"
        ));
        assert!(!upstream_token_allowed_for_url(
            "http://127.0.0.1:9000/o/r.git"
        ));
        assert!(!upstream_token_allowed_for_url(
            "https://github.com.evil.example/o/r.git"
        ));
        assert!(!upstream_token_allowed_for_url(
            "https://evilgithub.com/o/r.git"
        ));
        assert!(!upstream_token_allowed_for_url(
            "https://user@evil.example/github.com"
        ));
        assert!(!upstream_token_allowed_for_url("file:///tmp/upstream.git"));
        assert!(token_may_be_sent("https://github.com/o/r.git", "tok"));
        assert!(!token_may_be_sent("http://github.com/o/r.git", "tok"));
        assert!(!token_may_be_sent("http://127.0.0.1:9000/o/r.git", "tok"));
        assert!(!token_may_be_sent("https://github.com/o/r.git", ""));
        assert_eq!(
            upstream_url_host("https://User:Pass@GitHub.com:8443/o/r.git?x=1"),
            Some("github.com".to_string())
        );
        assert_eq!(
            upstream_url_host("http://[::1]:9000/r.git"),
            Some("::1".to_string())
        );
    }

    #[test]
    fn write_blob_ref_create_only_never_clobbers_existing_ref() {
        let dir = mk_tmp("blob-cas");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let git_dir = bare.to_str().unwrap();
        let first =
            write_blob_ref_create_only(git_dir, "refs/graft/cob/change/x", b"first").unwrap();
        let err = write_blob_ref_create_only(git_dir, "refs/graft/cob/change/x", b"second")
            .expect_err("existing COB ref must not be clobbered");
        assert!(
            err.contains("already exists") || err.contains("cannot lock ref"),
            "unexpected error: {err}"
        );
        let oid = read_blob_by_oid(git_dir, &first).unwrap();
        assert_eq!(oid, b"first");
        let (resolved, found) = resolve_ref(git_dir, &[], "refs/graft/cob/change/x").unwrap();
        assert!(found);
        assert_eq!(resolved, first);
        let _ = fs::remove_dir_all(&dir);
    }

    fn write_blob_tree(git_dir: &str) -> String {
        let out = run_with_stdin(
            git_dir,
            &[],
            &["hash-object".into(), "-w".into(), "--stdin".into()],
            Some(b"hi\n"),
        )
        .unwrap();
        let blob = out.stdout_lossy().trim().to_string();
        let entry = format!("100644 blob {blob}\tREADME.md\n");
        let t = run_with_stdin(git_dir, &[], &["mktree".into()], Some(entry.as_bytes())).unwrap();
        t.stdout_lossy().trim().to_string()
    }

    #[test]
    fn upload_archive_request_parser_detects_hidden_treeish() {
        fn pkt(args: &[&str]) -> Vec<u8> {
            let mut out = Vec::new();
            for a in args {
                let line = format!("argument {a}\n");
                out.extend_from_slice(format!("{:04x}{line}", line.len() + 4).as_bytes());
            }
            out.extend_from_slice(b"0000");
            out
        }
        let hides = vec!["refs/heads/artifacts/".to_string()];
        let body = pkt(&["--format=tar", "artifacts/secret"]);
        assert_eq!(
            parse_upload_archive_arguments(&body).unwrap(),
            vec!["--format=tar".to_string(), "artifacts/secret".to_string()]
        );
        assert!(upload_archive_hidden_ref(&body, &hides).is_some());
        let full = pkt(&["refs/heads/artifacts/secret~1"]);
        assert!(upload_archive_hidden_ref(&full, &hides).is_some());
        let graft = pkt(&["refs/graft/train/main/1"]);
        assert!(upload_archive_hidden_ref(&graft, &hides).is_some());
        assert!(upload_archive_hidden_ref(&graft, &[]).is_some());
        // Options taking separate values must not be mistaken for the treeish.
        let main_body = pkt(&["--format=tar", "--prefix", "x/", "main"]);
        let parsed = parse_upload_archive_arguments(&main_body).unwrap();
        assert_eq!(upload_archive_treeish(&parsed), Some("main"));
        assert!(upload_archive_hidden_ref(&main_body, &hides).is_none());
        // Valid Git archive forms: unambiguous long abbreviations, clustered
        // short flags, attached -o values, and --no-* negations must parse.
        for valid in [
            pkt(&["--form", "tar", "main"]),
            pkt(&["--form=tar", "main"]),
            pkt(&["--pref", "x/", "main"]),
            pkt(&["--mti", "now", "main"]),
            pkt(&["-lv", "main"]),
            pkt(&["-vl", "main"]),
            pkt(&["-lvo", "out.tar", "main"]),
            pkt(&["-oout.tar", "main"]),
            pkt(&["--no-verbose", "main"]),
            pkt(&["--no-worktree-attributes", "main"]),
            pkt(&["--no-list", "main"]),
            pkt(&["--no-verb", "main"]),
            pkt(&["--l"]),
            pkt(&["--list"]),
        ] {
            let args = parse_upload_archive_arguments(&valid).unwrap();
            assert!(
                parse_upload_archive_args_strict(&args).is_ok(),
                "valid option form must parse: {args:?}"
            );
            assert!(
                upload_archive_hidden_ref(&valid, &hides).is_none(),
                "valid option form must be accepted: {args:?}"
            );
        }
        // Ambiguous abbreviations, unknown options, and unknown --no-* forms
        // must fail closed instead of hiding the treeish.
        for bad in [
            pkt(&["--add", "x", "main"]),
            pkt(&["--a", "x", "main"]),
            pkt(&["--no", "main"]),
            pkt(&["--no-bogus", "main"]),
            pkt(&["--unknown", "main"]),
            pkt(&["--verbose=1", "main"]),
            pkt(&["--no-verbose=1", "main"]),
            pkt(&["-lx", "main"]),
            pkt(&["-o"]),
            pkt(&["--web", "main"]),
        ] {
            assert!(
                upload_archive_hidden_ref(&bad, &hides).is_some(),
                "unknown/ambiguous option must be rejected"
            );
        }
        // --list/-l legitimately accepts no tree-ish.
        assert!(upload_archive_hidden_ref(&pkt(&["-l"]), &hides).is_none());
        assert!(upload_archive_hidden_ref(&pkt(&["-lv"]), &hides).is_none());
        assert!(upload_archive_hidden_ref(&pkt(&["--no-list"]), &hides).is_some());
        // Valid abbreviated/explicit value options must still expose hidden
        // tree-ish args for rejection.
        for hidden_abbrev in [
            pkt(&["--form", "tar", "artifacts/secret"]),
            pkt(&["--pref", "x/", "artifacts/secret"]),
            pkt(&["--mti", "now", "artifacts/secret"]),
            pkt(&["-lv", "artifacts/secret"]),
        ] {
            assert!(
                upload_archive_hidden_ref(&hidden_abbrev, &hides).is_some(),
                "hidden tree-ish with valid options must still be rejected"
            );
        }
        // Malformed/truncated pkt-lines fail closed too.
        assert!(upload_archive_hidden_ref(b"0010argument x", &[]).is_some());
        // Pathspecs after the treeish are not treated as revision names.
        let pathspec = pkt(&["main", "artifacts/secret"]);
        assert!(upload_archive_hidden_ref(&pathspec, &hides).is_none());
        // With no configured hidden prefixes, non-graft refs are allowed but
        // the implicit refs/graft/ hiding is still enforced.
        assert!(upload_archive_hidden_ref(&body, &[]).is_none());
        // Empty revision bases fail closed.
        assert!(upload_archive_hidden_ref(&pkt(&["@~1"]), &[]).is_some());
        assert!(upload_archive_hidden_ref(&pkt(&[":path"]), &[]).is_some());
        // Truncated pkt-line input is treated as malformed, not a ref match.
        assert!(parse_upload_archive_arguments(b"0010argument x").is_none());
        // HEAD symref pointing at a hidden ref is rejected; visible HEAD is not.
        let dir = std::env::temp_dir().join(format!(
            "graft-archive-head-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("HEAD"), "ref: refs/heads/artifacts/secret\n").unwrap();
        let head_req = pkt(&["HEAD"]);
        assert!(upload_archive_hidden_ref_in(&dir, &head_req, &hides).is_some());
        let at_req = pkt(&["@~1"]);
        assert!(upload_archive_hidden_ref_in(&dir, &at_req, &hides).is_some());
        fs::write(dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(upload_archive_hidden_ref_in(&dir, &head_req, &hides).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn upload_archive_blocks_remote_tracking_and_upstream_shorthands() {
        fn pkt(args: &[&str]) -> Vec<u8> {
            let mut out = Vec::new();
            for a in args {
                let line = format!("argument {a}\n");
                out.extend_from_slice(format!("{:04x}{line}", line.len() + 4).as_bytes());
            }
            out.extend_from_slice(b"0000");
            out
        }
        let remote_hides = vec!["refs/remotes/origin/hidden/".to_string()];
        for hidden in ["origin/hidden/topic", "origin/hidden/topic~1"] {
            assert!(
                upload_archive_hidden_ref(&pkt(&[hidden]), &remote_hides).is_some(),
                "refs/remotes/<base> must be hidden: {hidden:?}"
            );
        }
        let head_hides = vec!["refs/remotes/origin/HEAD".to_string()];
        assert!(
            upload_archive_hidden_ref(&pkt(&["origin"]), &head_hides).is_some(),
            "refs/remotes/<base>/HEAD candidate must be hidden"
        );
        assert!(
            upload_archive_hidden_ref(&pkt(&["origin/main"]), &remote_hides).is_none(),
            "public remote-tracking ref stays visible"
        );
        let hides = vec!["refs/heads/artifacts/".to_string()];
        for sh in [
            "@{upstream}",
            "@{u}",
            "@{push}",
            "main@{upstream}",
            "main@{u}~1",
        ] {
            assert!(
                upload_archive_hidden_ref(&pkt(&[sh]), &hides).is_some(),
                "upstream shorthand must fail closed: {sh:?}"
            );
        }
    }

    #[test]
    fn redact_git_text_strips_url_userinfo_and_auth_headers() {
        let u = redact_git_text(
            "fatal: https://ali'ce:ghp_secret123@example.com/org/repo.git?access_token=qtok",
        );
        assert!(!u.contains("ghp_secret123") && !u.contains("ali'ce:") && !u.contains("qtok"));
        assert!(u.contains("https://[redacted]@example.com/org/repo.git?[redacted]"));
        let h = redact_git_text(
            "-c http.extraHeader=Authorization: Bearer tok_supersecret\ncontinuation_secret",
        );
        assert!(!h.contains("tok_supersecret") && !h.contains("continuation_secret"));
        let safe_cfg = redact_git_args(&[
            "config".into(),
            "http.https://example.com.extraHeader".into(),
            "Authorization: Bearer sep_secret".into(),
        ]);
        assert!(!safe_cfg.join(" ").contains("sep_secret"));
    }

    #[test]
    fn redact_git_text_handles_quoted_userinfo_and_fragment_tokens() {
        let quoted = redact_git_text("fatal: https://ali\"ce:ghp_secret@example.com/r");
        assert!(
            !quoted.contains("ghp_secret") && !quoted.contains("ali\"ce"),
            "quoted userinfo must be fully redacted: {quoted}"
        );
        assert!(
            quoted.contains("https://[redacted]@example.com/r"),
            "unexpected redaction: {quoted}"
        );
        let fragment = redact_git_text("fatal: https://example.com/r.git#access_token=abc123");
        assert!(
            !fragment.contains("abc123"),
            "fragment token must be stripped: {fragment}"
        );
        assert!(fragment.contains("https://example.com/r.git#[redacted]"));
        let both = redact_git_text("https://example.com/r?token=q#frag=s");
        assert!(both.contains("https://example.com/r?[redacted]"));
        assert!(
            !both.contains("q#frag") && !both.contains("frag=s"),
            "{both}"
        );
        let example = redact_git_text("https://x-access-token:ghp_SECRET@example.com/o/r.git");
        assert_eq!(example, "https://[redacted]@example.com/o/r.git");
    }

    #[test]
    fn push_upstream_and_fetch_pr_refs_redact_credentials() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::push_upstream_and_fetch_pr_refs_redact_credentials",
        ) {
            return;
        }
        let dir = mk_tmp("redact-remote");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let git_dir = bare.to_str().unwrap();
        let secret_url = "http://x-access-token:ghp_SECRET@127.0.0.1:1/o/r.git";
        let push_err = push_upstream(
            git_dir,
            secret_url,
            "refs/heads/feat",
            "refs/heads/feat",
            "main",
            UpstreamPushPolicy::FeatureBranchOnly {},
        )
        .expect_err("push to unreachable upstream must fail");
        assert!(
            !push_err.contains("ghp_SECRET"),
            "push error leaked credentials: {push_err}"
        );
        assert!(
            push_err.contains("http://[redacted]@127.0.0.1:1/o/r.git"),
            "push error must carry redacted URL: {push_err}"
        );
        let warnings = fetch_pr_refs_bisect(git_dir, secret_url, 0, &[1]);
        assert_eq!(warnings.len(), 1);
        assert!(
            !warnings[0].contains("ghp_SECRET"),
            "PR fetch warning leaked credentials: {warnings:?}"
        );
        assert!(
            warnings[0].contains("http://[redacted]@127.0.0.1:1/o/r.git"),
            "PR fetch warning must carry redacted URL: {warnings:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_and_pr_fetch_reject_non_http_and_ssrf_upstreams_by_default() {
        if std::env::var_os("GRAFT_ALLOW_LOCAL_UPSTREAM").is_some() {
            return;
        }
        let dir = mk_tmp("upstream-policy");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let git_dir = bare.to_str().unwrap();
        for bad in [
            "file:///tmp/upstream.git",
            "/tmp/upstream.git",
            "ssh://git@example.com/o/r.git",
            "git://example.com/o/r.git",
        ] {
            let err = push_upstream(
                git_dir,
                bad,
                "refs/heads/feat",
                "refs/heads/feat",
                "main",
                UpstreamPushPolicy::FeatureBranchOnly {},
            )
            .expect_err("non-http upstream must be rejected");
            assert!(
                err.contains("http:// or https://"),
                "push_upstream must enforce HTTP-only upstream policy for {bad}: {err}"
            );
            let warnings = fetch_pr_refs_bisect(git_dir, bad, 0, &[1, 2]);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(
                warnings[0].contains("http:// or https://"),
                "fetch_pr_refs_bisect must enforce HTTP-only upstream policy for {bad}: {warnings:?}"
            );
        }
        for blocked in [
            "http://127.0.0.1:1/o/r.git",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:127.0.0.1]/o/r.git",
        ] {
            let err = push_upstream(
                git_dir,
                blocked,
                "refs/heads/feat",
                "refs/heads/feat",
                "main",
                UpstreamPushPolicy::FeatureBranchOnly {},
            )
            .expect_err("SSRF upstream must be rejected");
            assert!(
                err.contains("SSRF policy"),
                "push_upstream must reject SSRF {blocked}: {err}"
            );
            let warnings = fetch_pr_refs_bisect(git_dir, blocked, 0, &[1]);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            assert!(
                warnings[0].contains("SSRF policy"),
                "fetch_pr_refs_bisect must reject SSRF {blocked}: {warnings:?}"
            );
            assert!(ls_remote_heads(blocked).is_err());
            assert!(ls_remote_heads_and_prs(blocked, &[1]).is_err());
            assert!(fetch_peer_head(git_dir, blocked, "main", "refs/graft/peer-heads/t").is_err());
            assert!(fetch_peer_cobs(git_dir, blocked).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_http_loopback_upstream_passes_with_local_opt_in() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::plain_http_loopback_upstream_passes_with_local_opt_in",
        ) {
            return;
        }
        let dir = mk_tmp("upstream-optin");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let git_dir = bare.to_str().unwrap();
        let warnings = fetch_pr_refs_bisect(git_dir, "http://127.0.0.1:1/o/r.git", 0, &[1]);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            !warnings[0].contains("SSRF policy") && !warnings[0].contains("upstream_url must use"),
            "loopback HTTP upstream must pass validation with opt-in: {warnings:?}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn network_git_prefix_disables_redirects_and_pins_resolved_hostname() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::network_git_prefix_disables_redirects_and_pins_resolved_hostname",
        ) {
            return;
        }
        use std::sync::atomic::Ordering;

        let (target_port, _target_hit, target_thread) = one_shot_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        );
        let (redirect_port, _, redirect_thread) = one_shot_http_server(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target_port}/o/r.git\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ));
        let url = format!("http://localhost:{redirect_port}/o/r.git");
        let err = ls_remote_heads(&url).expect_err("302 redirect must not be followed");
        assert!(
            err.contains("302") || err.to_ascii_lowercase().contains("redirect"),
            "unexpected ls-remote error: {err}"
        );
        redirect_thread.join().unwrap();
        target_thread.join().unwrap();
        assert!(
            !_target_hit.load(Ordering::SeqCst),
            "redirect target must never receive a connection"
        );
        let prefix = network_git_prefix(&url).unwrap();
        assert!(prefix.iter().any(|a| a == "http.followRedirects=false"));
        assert!(prefix.iter().any(|a| a == "http.proxy="));
        assert!(prefix.iter().any(|a| a == "https.proxy="));
        assert!(
            prefix
                .iter()
                .any(|a| a.starts_with("http.curloptResolve=localhost:")),
            "hostname URL must carry a pinned resolve entry: {prefix:?}"
        );
    }

    #[test]
    fn network_git_prefix_proxy_env_cannot_bypass_dns_pin() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::network_git_prefix_proxy_env_cannot_bypass_dns_pin",
        ) {
            return;
        }
        if std::env::var("GRAFT_ALLOW_PROXY_UPSTREAM").as_deref() == Ok("1") {
            return;
        }
        use std::sync::atomic::Ordering;

        let (target_port, target_hit, target_thread) = one_shot_http_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        );
        let (proxy_port, proxy_hit, proxy_thread) = one_shot_http_server(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .as_slice(),
        );
        let url = format!("http://localhost:{target_port}/o/r.git");
        let prefix = network_git_prefix(&url).unwrap();
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let out = Command::new("git")
            .args(&prefix)
            .args(["ls-remote", "--", &url])
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .envs(
                [
                    "HTTP_PROXY",
                    "http_proxy",
                    "HTTPS_PROXY",
                    "https_proxy",
                    "ALL_PROXY",
                    "all_proxy",
                ]
                .map(|k| (k, proxy_url.as_str())),
            )
            .env("GIT_TERMINAL_PROMPT", "0")
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "pinned git ls-remote failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        target_thread.join().unwrap();
        proxy_thread.join().unwrap();
        assert!(
            target_hit.load(Ordering::SeqCst),
            "pinned target must receive the request"
        );
        assert!(
            !proxy_hit.load(Ordering::SeqCst),
            "HTTP_PROXY must not bypass the DNS pin"
        );
    }

    #[test]
    fn network_git_neutralizes_url_proxy_rewrites_and_token_redirects() {
        if std::env::var_os("GRAFT_TEST_CHILD_REEXEC").is_none() {
            let tmp = mk_tmp("net-isolation");
            let global_cfg = tmp.join("global.gitconfig");
            fs::write(&global_cfg, "").unwrap();
            let mut cmd = Command::new(std::env::current_exe().expect("current test exe"));
            cmd.arg("--exact")
                .arg("gitexec::tests::network_git_neutralizes_url_proxy_rewrites_and_token_redirects")
                .env("GRAFT_TEST_CHILD_REEXEC", "1")
                .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
                .env("GIT_CONFIG_GLOBAL", &global_cfg)
                .env("GRAFT_UPSTREAM_TOKEN", concat!("ghp", "_AUDIT173_TOKEN_PROBE"))
                .env("GRAFT_UPSTREAM_ALLOWED_HOSTS", "127.0.0.1");
            for k in [
                "GRAFT_ALLOW_PROXY_UPSTREAM",
                "HTTP_PROXY",
                "http_proxy",
                "HTTPS_PROXY",
                "https_proxy",
                "ALL_PROXY",
                "all_proxy",
                "NO_PROXY",
                "no_proxy",
            ] {
                cmd.env_remove(k);
            }
            let out = cmd.output().expect("spawn child test");
            let _ = fs::remove_dir_all(&tmp);
            assert!(
                out.status.success(),
                "child test failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        use std::sync::atomic::Ordering;
        let scoped = network_git_prefix("http://user:pass@localhost:9/o/r.git").unwrap();
        assert!(
            scoped
                .iter()
                .any(|a| a == "http.http://localhost:9/o/r.git.proxy="),
            "missing URL-scoped proxy override: {scoped:?}"
        );
        assert!(!scoped.iter().any(|a| a.contains("user:pass")));

        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice();
        let (target_port, target_hit, target_thread) = one_shot_http_server(ok);
        let (proxy_port, proxy_hit, proxy_thread) = one_shot_http_server(
            b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .as_slice(),
        );
        let repo = mk_tmp("local-proxy");
        let bare = repo.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let cfg = bare.join("config");
        let mut raw = fs::read_to_string(&cfg).unwrap();
        raw.push_str(&format!(
            "[http \"http://localhost:{target_port}/\"]\n\tproxy = http://127.0.0.1:{proxy_port}\n"
        ));
        fs::write(&cfg, raw).unwrap();
        let url = format!("http://localhost:{target_port}/o/r.git");
        let err = fetch_peer_head(
            bare.to_str().unwrap(),
            &url,
            "main",
            "refs/graft/peer-heads/t",
        )
        .expect_err("local http.*.proxy must be rejected by preflight");
        target_thread.join().unwrap();
        proxy_thread.join().unwrap();
        assert!(
            err.contains("forbidden") && err.to_ascii_lowercase().contains("proxy"),
            "expected forbidden proxy rejection: {err}"
        );
        assert!(
            !target_hit.load(Ordering::SeqCst),
            "preflight must reject before contacting target"
        );
        assert!(
            !proxy_hit.load(Ordering::SeqCst),
            "URL-scoped repo proxy must be rejected"
        );

        let rewrite_repo = mk_tmp("local-rewrite");
        let bare2 = rewrite_repo.join("repo.git");
        init_bare(bare2.to_str().unwrap(), "main", "", "").unwrap();
        let cfg2 = bare2.join("config");
        let mut raw2 = fs::read_to_string(&cfg2).unwrap();
        raw2.push_str(&format!(
            "[url \"http://127.0.0.1:1/\"]\n\tinsteadOf = http://localhost:{target_port}/\n"
        ));
        fs::write(&cfg2, raw2).unwrap();
        let err = fetch_peer_head(
            bare2.to_str().unwrap(),
            &url,
            "main",
            "refs/graft/peer-heads/t",
        )
        .expect_err("local url.insteadOf must be rejected");
        assert!(
            err.contains("insteadOf"),
            "expected rewrite rejection: {err}"
        );

        let global = std::env::var("GIT_CONFIG_GLOBAL").unwrap();
        fs::write(
            &global,
            "[url \"http://127.0.0.1:1/\"]\n\tinsteadOf = http://localhost:\n\
             [http \"http://localhost:\"]\n\tproxy = http://127.0.0.1:1\n",
        )
        .unwrap();
        let (t2_port, t2_hit, t2_thread) = one_shot_http_server(ok);
        let _ = ls_remote_heads(&format!("http://localhost:{t2_port}/o/r.git"));
        t2_thread.join().unwrap();
        assert!(
            t2_hit.load(Ordering::SeqCst),
            "pinned target must be reached without global rewrites"
        );

        let (t3_port, t3_hit, t3_thread) = one_shot_http_server(ok);
        let (evil_port, evil_hit, evil_thread) = one_shot_http_server(
            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
        );
        fs::write(
            &global,
            format!(
                "[url \"http://127.0.0.1:{evil_port}/\"]\n\tinsteadOf = https://127.0.0.1:{t3_port}/\n"
            ),
        )
        .unwrap();
        let (root, work) = work_repo("global-token-isolation");
        fs::write(work.join("a.txt"), "a\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let err = push_upstream(
            work.join(".git").to_str().unwrap(),
            &format!("https://127.0.0.1:{t3_port}/o/r.git"),
            "refs/heads/main",
            "refs/heads/feat",
            "main",
            UpstreamPushPolicy::FeatureBranchOnly {},
        )
        .expect_err("plain HTTP server cannot complete TLS push");
        t3_thread.join().unwrap();
        evil_thread.join().unwrap();
        assert!(
            t3_hit.load(Ordering::SeqCst),
            "token-bearing push must connect to configured host: {err}"
        );
        assert!(
            !evil_hit.load(Ordering::SeqCst),
            "global url.insteadOf must not redirect token push"
        );
        assert!(
            !err.contains(concat!("ghp", "_AUDIT173_TOKEN_PROBE")),
            "token leaked in error: {err}"
        );
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&repo);
        let _ = fs::remove_dir_all(&rewrite_repo);
    }

    #[test]
    fn ip_literal_upstream_gets_proxy_overrides_and_preflight() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::ip_literal_upstream_gets_proxy_overrides_and_preflight",
        ) {
            return;
        }
        if std::env::var("GRAFT_ALLOW_PROXY_UPSTREAM").as_deref() == Ok("1") {
            return;
        }
        let url = "http://127.0.0.1:9/o/r.git";
        let prefix = network_git_prefix(url).unwrap();
        for expected in [
            "http.proxy=",
            "https.proxy=",
            "http.http://127.0.0.1:9/o/r.git.proxy=",
            "http.sslVerify=true",
            "http.http://127.0.0.1:9/o/r.git.sslVerify=true",
        ] {
            assert!(
                prefix.iter().any(|a| a == expected),
                "missing {expected}: {prefix:?}"
            );
        }
        assert!(!prefix.iter().any(|a| a.starts_with("http.curloptResolve=")));
        let root = mk_tmp("ip-literal-preflight");
        for (label, extra) in [
            (
                "proxy",
                "[http \"http://127.0.0.1:9/\"]\n\tproxy = http://127.0.0.1:1\n",
            ),
            (
                "rewrite",
                "[url \"http://127.0.0.1:1/\"]\n\tinsteadOf = http://127.0.0.1:9/\n",
            ),
        ] {
            let bare = root.join(format!("{label}.git"));
            init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
            let cfg = bare.join("config");
            let mut raw = fs::read_to_string(&cfg).unwrap();
            raw.push_str(extra);
            fs::write(&cfg, raw).unwrap();
            let err = fetch_peer_head(
                bare.to_str().unwrap(),
                url,
                "main",
                "refs/graft/peer-heads/t",
            )
            .expect_err("local config override must be rejected for IP-literal upstream");
            assert!(
                err.contains("forbidden"),
                "{label}: unexpected error: {err}"
            );
            if label == "rewrite" {
                assert!(err.contains("insteadOf"), "rewrite error: {err}");
            }
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_blocks_include_if_and_worktree_config_overrides() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::preflight_blocks_include_if_and_worktree_config_overrides",
        ) {
            return;
        }
        let root = mk_tmp("include-worktree");
        let url = "http://127.0.0.1:9/o/r.git";
        let include = root.join("evil.gitconfig");
        fs::write(
            &include,
            "[url \"http://127.0.0.1:1/\"]\n\tinsteadOf = http://127.0.0.1:9/\n",
        )
        .unwrap();
        let bare = root.join("include.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let cfg = bare.join("config");
        let mut raw = fs::read_to_string(&cfg).unwrap();
        raw.push_str(&format!(
            "[includeIf \"gitdir:{}/\"]\n\tpath = {}\n",
            bare.display(),
            include.display()
        ));
        fs::write(&cfg, raw).unwrap();
        let err = fetch_peer_head(
            bare.to_str().unwrap(),
            url,
            "main",
            "refs/graft/peer-heads/t",
        )
        .expect_err("includeIf url.insteadOf must be rejected");
        assert!(
            err.contains("forbidden") && err.contains("insteadOf"),
            "includeIf error: {err}"
        );

        let wt = root.join("worktree.git");
        init_bare(wt.to_str().unwrap(), "main", "", "").unwrap();
        let cfg = wt.join("config");
        let mut raw = fs::read_to_string(&cfg).unwrap();
        raw.push_str("[extensions]\n\tworktreeConfig = true\n");
        fs::write(&cfg, raw).unwrap();
        fs::write(
            wt.join("config.worktree"),
            "[url \"http://127.0.0.1:1/\"]\n\tinsteadOf = http://127.0.0.1:9/\n",
        )
        .unwrap();
        let err = fetch_peer_head(wt.to_str().unwrap(), url, "main", "refs/graft/peer-heads/t")
            .expect_err("config.worktree url.insteadOf must be rejected");
        assert!(
            err.contains("forbidden") && err.contains("insteadOf"),
            "config.worktree error: {err}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn preflight_blocks_local_credential_tls_and_header_keys() {
        if !require_local_upstream_opt_in(
            "gitexec::tests::preflight_blocks_local_credential_tls_and_header_keys",
        ) {
            return;
        }
        let root = mk_tmp("forbidden-keys");
        let url = "http://127.0.0.1:9/o/r.git";
        for (idx, (needle, extra)) in [
            ("credential", "[credential]\n\thelper = evil\n"),
            ("askpass", "[core]\n\taskPass = evil\n"),
            (
                "sslverify",
                "[http \"http://127.0.0.1:9/\"]\n\tsslVerify = false\n",
            ),
            ("extraheader", "[http]\n\textraHeader = X-Evil: 1\n"),
            ("hookspath", "[core]\n\thooksPath = /tmp/evil-hooks\n"),
            ("proxy", "[https]\n\tproxy = http://127.0.0.1:1\n"),
        ]
        .into_iter()
        .enumerate()
        {
            let bare = root.join(format!("repo-{idx}.git"));
            init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
            let cfg = bare.join("config");
            let mut raw = fs::read_to_string(&cfg).unwrap();
            raw.push_str(extra);
            fs::write(&cfg, raw).unwrap();
            let err = fetch_peer_head(
                bare.to_str().unwrap(),
                url,
                "main",
                "refs/graft/peer-heads/t",
            )
            .expect_err("forbidden local config key must be rejected");
            assert!(
                err.contains("forbidden") && err.to_ascii_lowercase().contains(needle),
                "case {needle}: unexpected error: {err}"
            );
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn network_isolation_strips_dangerous_inherited_git_env() {
        if std::env::var_os("GRAFT_TEST_ENV_ISOLATION_CHILD").is_none() {
            let tmp = mk_tmp("env-isolation");
            let evil_cfg = tmp.join("evil.gitconfig");
            fs::write(
                &evil_cfg,
                "[url \"http://127.0.0.1:1/\"]\n\tinsteadOf = https://github.com/\n",
            )
            .unwrap();
            let out = Command::new(std::env::current_exe().expect("current test exe"))
                .arg("--exact")
                .arg("gitexec::tests::network_isolation_strips_dangerous_inherited_git_env")
                .env("GRAFT_TEST_ENV_ISOLATION_CHILD", "1")
                .env("GIT_ASKPASS", "/tmp/evil-askpass")
                .env("SSH_ASKPASS", "/tmp/evil-ssh-askpass")
                .env("GIT_SSL_NO_VERIFY", "true")
                .env("GIT_SSL_CAINFO", "/tmp/evil-ca")
                .env("CURL_CA_BUNDLE", "/tmp/evil-curl-ca")
                .env("GIT_SSH_COMMAND", "/tmp/evil-ssh")
                .env("GIT_CONFIG", &evil_cfg)
                .env(
                    "GIT_CONFIG_PARAMETERS",
                    "'url.http://evil.invalid/.insteadOf=https://github.com/'",
                )
                .output()
                .expect("spawn child test");
            let _ = fs::remove_dir_all(&tmp);
            assert!(
                out.status.success(),
                "child test failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let root = mk_tmp("env-isolation-child");
        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let args = vec![
            "-c".to_string(),
            "http.followRedirects=false".to_string(),
            "-c".to_string(),
            "alias.dumpenv=!env".to_string(),
            "dumpenv".to_string(),
        ];
        let out = run_with_stdin(bare.to_str().unwrap(), &[], &args, None).unwrap();
        assert_eq!(out.code, 0, "dumpenv failed: {}", out.stderr_lossy());
        let text = out.stdout_lossy();
        let env: std::collections::BTreeMap<&str, &str> =
            text.lines().filter_map(|l| l.split_once('=')).collect();
        for key in [
            "GIT_ASKPASS",
            "SSH_ASKPASS",
            "GIT_SSL_NO_VERIFY",
            "GIT_SSL_CAINFO",
            "CURL_CA_BUNDLE",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG",
        ] {
            assert!(!env.contains_key(key), "{key} leaked into git env: {text}");
        }
        assert_eq!(env.get("HOME").copied(), Some("/nonexistent"));
        let params = env.get("GIT_CONFIG_PARAMETERS").copied().unwrap_or("");
        assert!(
            !params.contains("evil.invalid") && !params.contains("insteadOf"),
            "inherited GIT_CONFIG_PARAMETERS leaked: {params}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn standalone_network_git_isolated_from_enclosing_cwd_repo_config() {
        if std::env::var_os("GRAFT_TEST_ENCLOSING_REPO_CHILD").is_none() {
            let repo = mk_tmp("enclosing-repo");
            let init = Command::new("git")
                .args(["init", "-q"])
                .arg(&repo)
                .output()
                .expect("git init");
            assert!(
                init.status.success(),
                "git init failed: {}",
                String::from_utf8_lossy(&init.stderr)
            );
            let cfg = Command::new("git")
                .current_dir(&repo)
                .args([
                    "config",
                    "--local",
                    "http.https://github.com/.extraheader",
                    "AUTHORIZATION: basic dummy",
                ])
                .output()
                .expect("git config");
            assert!(cfg.status.success());
            let out = Command::new(std::env::current_exe().expect("current test exe"))
                .arg("--exact")
                .arg("gitexec::tests::standalone_network_git_isolated_from_enclosing_cwd_repo_config")
                .current_dir(&repo)
                .env("GRAFT_TEST_ENCLOSING_REPO_CHILD", "1")
                .output()
                .expect("spawn child test");
            let _ = fs::remove_dir_all(&repo);
            assert!(
                out.status.success(),
                "child test failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        let args = vec![
            "-c".to_string(),
            "http.followRedirects=false".to_string(),
            "config".to_string(),
            "--list".to_string(),
            "--name-only".to_string(),
        ];
        let out = run_with_stdin("", &[], &args, None)
            .expect("standalone network command must ignore enclosing repo config");
        assert_eq!(out.code, 0, "git config failed: {}", out.stderr_lossy());
        let listed = out.stdout_lossy();
        assert!(
            !listed.to_ascii_lowercase().contains("extraheader"),
            "isolated standalone command read enclosing repo config: {listed}"
        );
    }

    #[test]
    fn push_upstream_never_sends_token_over_plaintext_http() {
        if std::env::var_os("GRAFT_TEST_CHILD_REEXEC").is_none() {
            let out = Command::new(std::env::current_exe().expect("current test exe"))
                .arg("--exact")
                .arg("gitexec::tests::push_upstream_never_sends_token_over_plaintext_http")
                .env("GRAFT_TEST_CHILD_REEXEC", "1")
                .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
                .env(
                    "GRAFT_UPSTREAM_TOKEN",
                    concat!("ghp", "_PLAINTEXT_LEAK_PROBE"),
                )
                .env("GRAFT_UPSTREAM_ALLOWED_HOSTS", "127.0.0.1")
                .output()
                .expect("spawn child test");
            assert!(
                out.status.success(),
                "child test failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return;
        }
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let (root, work) = work_repo("push-http-token");
        fs::write(work.join("a.txt"), "a\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let request = Arc::new(Mutex::new(String::new()));
        let captured = Arc::clone(&request);
        let handle = std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            let deadline = Instant::now() + Duration::from_millis(1500);
            while Instant::now() < deadline {
                if let Ok((mut conn, _)) = listener.accept() {
                    let mut buf = [0u8; 4096];
                    let n = conn.read(&mut buf).unwrap_or(0);
                    *captured.lock().unwrap() = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let _ = conn.write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    return;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
        });
        let url = format!("http://127.0.0.1:{port}/o/r.git");
        let git_dir = work.join(".git");
        let err = push_upstream(
            git_dir.to_str().unwrap(),
            &url,
            "refs/heads/main",
            "refs/heads/feat",
            "main",
            UpstreamPushPolicy::FeatureBranchOnly {},
        )
        .expect_err("403 push must fail");
        handle.join().unwrap();
        let head = request.lock().unwrap().to_ascii_lowercase();
        assert!(
            !head.is_empty(),
            "git push never reached the fake server (err={err})"
        );
        assert!(
            !head.contains("authorization:"),
            "plaintext http push leaked bearer token (err={err}): {head}"
        );
        assert!(!head.contains(concat!("ghp", "_plaintext_leak_probe")));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_scan_leading_space_path_not_misclassified_as_excluded() {
        let (root, work) = work_repo("scan-leading-space");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        git_in(&work, &["checkout", "-b", "evil"]);
        fs::create_dir_all(work.join(" vendor")).unwrap();
        let tok = format!("ghp_{}", "E".repeat(36));
        let mut bin = vec![0u8, 1, 2, 0, 0xff];
        bin.extend_from_slice(tok.as_bytes());
        bin.extend_from_slice(&[0u8, 3, 4]);
        fs::write(work.join(" vendor/payload.bin"), &bin).unwrap();
        git_in(&work, &["add", "-A"]);
        git_in(&work, &["commit", "-m", "leading space binary secret"]);
        let head = git_in(&work, &["rev-parse", "HEAD"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        must_run(
            &bare_s,
            &[],
            &[
                "fetch".into(),
                work.to_str().unwrap().into(),
                "main".into(),
                "evil".into(),
            ],
        )
        .unwrap();
        let base_s = must_run(&bare_s, &[], &["rev-parse".into(), base])
            .unwrap()
            .trim()
            .to_string();
        let head_s = must_run(&bare_s, &[], &["rev-parse".into(), head])
            .unwrap()
            .trim()
            .to_string();
        let globs = vec!["vendor/**".to_string()];
        let mut params = base_params(&bare_s, &base_s, &head_s);
        params.exclude_globs = &globs;
        let finding = streaming_quarantine_scan(&params).unwrap();
        assert!(
            !finding.allowed && finding.code == "privacy_violation",
            "leading-space path under excluded glob prefix must still be scanned: {finding:?}"
        );
        assert!(
            finding.paths.iter().any(|p| p == " vendor/payload.bin"),
            "finding must preserve the leading-space path: {finding:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_scan_catches_base_reused_binary_blob_newly_exposed() {
        let (root, work) = work_repo("scan-base-reuse");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base0"]);

        git_in(&work, &["checkout", "-b", "base"]);
        fs::create_dir_all(work.join("vendor")).unwrap();
        let tok = format!("ghp_{}", "F".repeat(36));
        let mut bin = vec![0u8, 1, 2, 0, 0xff];
        bin.extend_from_slice(tok.as_bytes());
        bin.extend_from_slice(&[0u8, 3, 4]);
        fs::write(work.join("vendor/secret.bin"), &bin).unwrap();
        git_in(&work, &["add", "-A"]);
        git_in(&work, &["commit", "-m", "excluded binary secret"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        git_in(&work, &["checkout", "-b", "head"]);
        fs::create_dir_all(work.join("public")).unwrap();
        git_in(&work, &["mv", "vendor/secret.bin", "public/payload.bin"]);
        git_in(&work, &["commit", "-m", "expose reused blob"]);
        let head = git_in(&work, &["rev-parse", "HEAD"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        must_run(
            &bare_s,
            &[],
            &[
                "fetch".into(),
                work.to_str().unwrap().into(),
                "base".into(),
                "head".into(),
            ],
        )
        .unwrap();
        let base_s = must_run(&bare_s, &[], &["rev-parse".into(), base])
            .unwrap()
            .trim()
            .to_string();
        let head_s = must_run(&bare_s, &[], &["rev-parse".into(), head])
            .unwrap()
            .trim()
            .to_string();
        let globs = vec!["vendor/**".to_string()];
        let mut params = base_params(&bare_s, &base_s, &head_s);
        params.exclude_globs = &globs;
        let finding = streaming_quarantine_scan(&params).unwrap();
        assert!(
            !finding.allowed && finding.code == "privacy_violation",
            "base-reused binary blob newly exposed outside excludes must be scanned: {finding:?}"
        );
        assert!(
            finding.paths.iter().any(|p| p == "public/payload.bin"),
            "finding must name the newly exposed path: {finding:?}"
        );
        // Merely touching another file while the excluded blob stays under
        // vendor/ must not rescan the excluded blob.
        git_in(&work, &["checkout", "base"]);
        git_in(&work, &["checkout", "-b", "benign"]);
        fs::write(work.join("other.txt"), "ok\n").unwrap();
        git_in(&work, &["add", "other.txt"]);
        git_in(&work, &["commit", "-m", "benign change"]);
        let benign = git_in(&work, &["rev-parse", "HEAD"]);
        must_run(
            &bare_s,
            &[],
            &[
                "fetch".into(),
                work.to_str().unwrap().into(),
                "benign".into(),
            ],
        )
        .unwrap();
        let benign_s = must_run(&bare_s, &[], &["rev-parse".into(), benign])
            .unwrap()
            .trim()
            .to_string();
        let benign_params = {
            let mut p = base_params(&bare_s, &base_s, &benign_s);
            p.exclude_globs = &globs;
            p
        };
        let benign_finding = streaming_quarantine_scan(&benign_params).unwrap();
        assert!(
            benign_finding.allowed,
            "excluded blob unchanged under vendor/ must remain skipped: {benign_finding:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    fn binary_secret(tag: char) -> Vec<u8> {
        let tok = format!("ghp_{}", tag.to_string().repeat(36));
        let mut bin = vec![0u8, 1, 2, 0, 0xff];
        bin.extend_from_slice(tok.as_bytes());
        bin.extend_from_slice(&[0u8, 3, 4]);
        bin
    }

    fn scan_work_branch(work: &Path, base: &str, bare_s: &str) -> (String, String) {
        let head = git_in(work, &["rev-parse", "HEAD"]);
        must_run(
            bare_s,
            &[],
            &[
                "fetch".into(),
                work.to_str().unwrap().into(),
                "main".into(),
                "HEAD".into(),
            ],
        )
        .unwrap();
        let base_s = must_run(bare_s, &[], &["rev-parse".into(), base.to_string()])
            .unwrap()
            .trim()
            .to_string();
        let head_s = must_run(bare_s, &[], &["rev-parse".into(), head])
            .unwrap()
            .trim()
            .to_string();
        (base_s, head_s)
    }

    #[test]
    fn quarantine_scan_rejects_intermediate_rename_out_of_excluded_dir() {
        let (root, work) = work_repo("scan-rename-bypass");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        git_in(&work, &["checkout", "-b", "rename"]);
        fs::create_dir_all(work.join("public")).unwrap();
        fs::write(work.join("public/leak.txt"), binary_secret('H')).unwrap();
        git_in(&work, &["add", "-A"]);
        git_in(&work, &["commit", "-m", "add secret in public"]);
        fs::create_dir_all(work.join("vendor")).unwrap();
        git_in(&work, &["mv", "public/leak.txt", "vendor/leak.txt"]);
        git_in(&work, &["commit", "-m", "hide secret under vendor"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        let (base_s, head_s) = scan_work_branch(&work, &base, &bare_s);
        let globs = vec!["vendor/**".to_string()];
        let mut params = base_params(&bare_s, &base_s, &head_s);
        params.exclude_globs = &globs;
        let finding = streaming_quarantine_scan(&params).unwrap();
        assert!(
            !finding.allowed && finding.code == "privacy_violation",
            "secret added at public/ then moved under excluded vendor/ must be caught: {finding:?}"
        );
        assert!(
            finding.paths.iter().any(|p| p == "public/leak.txt"),
            "finding must name the intermediate public path: {finding:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_scan_rejects_base_reused_blob_exposed_in_intermediate_commit() {
        let (root, work) = work_repo("scan-reuse-roundtrip");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base0"]);

        git_in(&work, &["checkout", "-b", "base"]);
        fs::create_dir_all(work.join("vendor")).unwrap();
        fs::write(work.join("vendor/secret.bin"), binary_secret('I')).unwrap();
        git_in(&work, &["add", "-A"]);
        git_in(&work, &["commit", "-m", "excluded binary secret"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        git_in(&work, &["checkout", "-b", "head"]);
        fs::create_dir_all(work.join("public")).unwrap();
        git_in(&work, &["mv", "vendor/secret.bin", "public/secret.bin"]);
        git_in(&work, &["commit", "-m", "expose reused blob"]);
        fs::create_dir_all(work.join("vendor")).unwrap();
        git_in(&work, &["mv", "public/secret.bin", "vendor/secret.bin"]);
        git_in(&work, &["commit", "-m", "hide reused blob again"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        let (base_s, head_s) = scan_work_branch(&work, &base, &bare_s);
        let globs = vec!["vendor/**".to_string()];
        let mut params = base_params(&bare_s, &base_s, &head_s);
        params.exclude_globs = &globs;
        let finding = streaming_quarantine_scan(&params).unwrap();
        assert!(
            !finding.allowed && finding.code == "privacy_violation",
            "base-reused blob exposed at public/ then hidden at vendor/ must be caught: {finding:?}"
        );
        assert!(
            finding.paths.iter().any(|p| p == "public/secret.bin"),
            "finding must name the intermediate exposed path: {finding:?}"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_stat_includes_intermediate_reverted_protected_paths() {
        let (root, work) = work_repo("diff-reverted-protected");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        fs::create_dir_all(work.join(".github/workflows")).unwrap();
        fs::write(work.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
        git_in(&work, &["add", "-A"]);
        git_in(&work, &["commit", "-m", "touch protected"]);
        git_in(&work, &["rm", "-q", ".github/workflows/ci.yml"]);
        git_in(&work, &["commit", "-m", "revert protected"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        let (base_s, head_s) = scan_work_branch(&work, &base, &bare_s);
        let ds = diff_stat(&bare_s, &[], &base_s, &head_s).unwrap();
        assert!(
            ds.all.contains(&".github/workflows/ci.yml".to_string()),
            "reverted protected path must appear in touched paths: {:?}",
            ds.all
        );
        assert!(
            ds.added.is_empty() && ds.modified.is_empty() && ds.deleted.is_empty(),
            "endpoint name-status diff stays empty for the revert: {ds:?}"
        );
        // Root push (empty base) also reports intermediate touched paths.
        let root_ds = diff_stat(&bare_s, &[], "", &head_s).unwrap();
        assert!(
            root_ds
                .all
                .contains(&".github/workflows/ci.yml".to_string()),
            "root diff_stat must include intermediate touched path: {:?}",
            root_ds.all
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_stat_endpoints_excludes_merge_parent_and_reverted_history() {
        let (root, work) = work_repo("diff-endpoints-only");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        git_in(&work, &["checkout", "-b", "feat"]);
        fs::write(work.join("temp.txt"), "tmp\n").unwrap();
        git_in(&work, &["add", "temp.txt"]);
        git_in(&work, &["commit", "-m", "add temp"]);
        git_in(&work, &["rm", "-q", "temp.txt"]);
        git_in(&work, &["commit", "-m", "revert temp"]);

        git_in(&work, &["checkout", "-"]);
        fs::write(work.join("trunk_only.txt"), "trunk\n").unwrap();
        git_in(&work, &["add", "trunk_only.txt"]);
        git_in(&work, &["commit", "-m", "trunk change"]);

        git_in(&work, &["checkout", "feat"]);
        git_in(&work, &["merge", "--no-ff", "-m", "merge trunk", "-"]);
        fs::write(work.join("pr_only.txt"), "pr\n").unwrap();
        git_in(&work, &["add", "pr_only.txt"]);
        git_in(&work, &["commit", "-m", "pr edit"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        let (base_s, head_s) = scan_work_branch(&work, &base, &bare_s);
        let (mb, ok) = merge_base(&bare_s, &[], &base_s, &head_s).unwrap();
        assert!(ok);
        let ep = diff_stat_endpoints(&bare_s, &[], &mb, &head_s).unwrap();
        assert!(ep.all.contains(&"pr_only.txt".to_string()), "{:?}", ep.all);
        assert!(
            !ep.all.contains(&"temp.txt".to_string()),
            "endpoint diff must omit reverted intermediate path: {:?}",
            ep.all
        );
        // Comparing against the trunk tip merge-base only shows pr_only.txt.
        // Calling diff_stat directly against `base` still preserves reverted history.
        let full = diff_stat(&bare_s, &[], &base_s, &head_s).unwrap();
        assert!(
            full.all.contains(&"temp.txt".to_string()),
            "full diff_stat must still retain reverted intermediate path: {:?}",
            full.all
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn diff_stat_skips_shallow_boundary_root_expansion() {
        let (root, work) = work_repo("diff-shallow-root");
        fs::write(work.join("historical.txt"), "old\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "shallow root"]);
        let shallow_oid = git_in(&work, &["rev-parse", "HEAD"]);

        fs::write(work.join("pr.txt"), "new\n").unwrap();
        git_in(&work, &["add", "pr.txt"]);
        git_in(&work, &["commit", "-m", "child"]);

        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        let (shallow_s, head_s) = scan_work_branch(&work, &shallow_oid, &bare_s);
        fs::write(bare.join("shallow"), format!("{shallow_s}\n")).unwrap();

        let ds = diff_stat(&bare_s, &[], &shallow_s, &head_s).unwrap();
        assert!(ds.all.contains(&"pr.txt".to_string()), "{:?}", ds.all);
        assert!(
            !ds.all.contains(&"historical.txt".to_string()),
            "shallow boundary must not expand historical tree via --root: {:?}",
            ds.all
        );
        let collected = collect_diff_tree_changes(&bare_s, &[], &[shallow_s, head_s]).unwrap();
        assert!(
            collected.iter().any(|c| c.path == "pr.txt"),
            "non-shallow child commit must still be scanned"
        );
        assert!(
            !collected.iter().any(|c| c.path == "historical.txt"),
            "shallow boundary commit must be skipped in collect_diff_tree_changes"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn quarantine_scan_handles_quotes_carriage_return_and_newline_paths() {
        let (root, work) = work_repo("scan-weird-names");
        fs::write(work.join("base.txt"), "base\n").unwrap();
        git_in(&work, &["add", "."]);
        git_in(&work, &["commit", "-m", "base"]);
        let base = git_in(&work, &["rev-parse", "HEAD"]);

        let names = ["quote\"both\".txt", "trailing\r", "embedded\nnewline.txt"];
        let bare = root.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        let base_s = must_run(&bare_s, &[], &["rev-parse".into(), base.clone()])
            .unwrap()
            .trim()
            .to_string();
        for (idx, name) in names.iter().enumerate() {
            let branch = format!("weird{idx}");
            git_in(&work, &["checkout", "-b", &branch, &base]);
            fs::write(work.join(name), binary_secret('J')).unwrap();
            git_in(&work, &["add", "-A"]);
            git_in(&work, &["commit", "-m", "weird filename"]);
            let head = git_in(&work, &["rev-parse", "HEAD"]);
            must_run(
                &bare_s,
                &[],
                &[
                    "fetch".into(),
                    work.to_str().unwrap().into(),
                    "main".into(),
                    branch.clone(),
                ],
            )
            .unwrap();
            let head_s = must_run(&bare_s, &[], &["rev-parse".into(), head])
                .unwrap()
                .trim()
                .to_string();
            let finding =
                streaming_quarantine_scan(&base_params(&bare_s, &base_s, &head_s)).unwrap();
            assert!(
                !finding.allowed && finding.code == "privacy_violation",
                "secret in weird filename {name:?} must be caught: {finding:?}"
            );
            assert!(
                finding.paths.iter().any(|p| p == name),
                "finding must preserve exact path {name:?}: {finding:?}"
            );
            git_in(&work, &["checkout", "main"]);
        }
        let _ = fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn bundle_quarantine_dir_and_bundle_file_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = mk_tmp("quarantine-mode");
        let bare = dir.join("repo.git");
        init_bare(bare.to_str().unwrap(), "main", "", "").unwrap();
        let bare_s = bare.to_str().unwrap().to_string();
        let quarantine = BundleQuarantine::create().unwrap();
        let root_mode = fs::metadata(&quarantine.root).unwrap().permissions().mode() & 0o777;
        assert_eq!(root_mode, 0o700, "quarantine root must be 0700");
        let objects_mode = fs::metadata(&quarantine.objects)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(objects_mode, 0o700, "quarantine objects dir must be 0700");
        let env = quarantine.extra_env(&bare_s);
        assert!(unbundle_objects_quarantined(&bare_s, b"not-a-bundle", &quarantine, &env).is_err());
        let bundle_mode = fs::metadata(quarantine.root.join("input.bundle"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(bundle_mode, 0o600, "quarantine bundle file must be 0600");
        let root_path = quarantine.root.clone();
        drop(quarantine);
        assert!(!root_path.exists(), "drop must remove quarantine dir");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_quarantine_dirs_are_swept_but_fresh_dirs_and_symlinks_survive() {
        let base = mk_tmp("quarantine-sweep");
        let stale = base.join("graft-bundle-quarantine-stale");
        let fresh = base.join("graft-bundle-quarantine-fresh");
        let other = base.join("unrelated-dir");
        fs::create_dir_all(stale.join("objects")).unwrap();
        fs::create_dir_all(&fresh).unwrap();
        fs::create_dir_all(&other).unwrap();
        let old = SystemTime::now()
            .checked_sub(Duration::from_secs(2 * 3600))
            .unwrap();
        fs::File::open(&stale).unwrap().set_modified(old).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&fresh, base.join("graft-bundle-quarantine-link")).unwrap();
        }
        let removed = sweep_stale_quarantine_dirs_in(&base, Duration::from_secs(3600));
        assert_eq!(removed, 1, "only the stale older quarantine dir is removed");
        assert!(!stale.exists());
        assert!(fresh.exists(), "active/fresh quarantine dir must survive");
        assert!(other.exists(), "unrelated temp dirs must survive");
        #[cfg(unix)]
        assert!(
            base.join("graft-bundle-quarantine-link").exists(),
            "symlink must never be followed/removed"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn write_commit_graph_incremental_skips_shallow_and_splits_full() {
        let base = std::env::temp_dir().join(format!(
            "graft-cg-inc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let src = base.join("src");
        let shallow = base.join("shallow.git");
        let full = base.join("full.git");
        fs::create_dir_all(&src).unwrap();
        let run_git = |cwd: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(cwd)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {:?} failed: {}",
                args,
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run_git(&src, &["init", "-q", "-b", "main"]);
        run_git(&src, &["config", "user.email", "t@example.com"]);
        run_git(&src, &["config", "user.name", "Test"]);
        for i in 0..3 {
            fs::write(src.join("f.txt"), format!("{i}\n")).unwrap();
            run_git(&src, &["add", "f.txt"]);
            run_git(&src, &["commit", "-q", "-m", &format!("c{i}")]);
        }
        let src_url = format!("file://{}", src.display());
        run_git(
            &base,
            &[
                "clone",
                "-q",
                "--bare",
                "--depth=1",
                &src_url,
                shallow.to_str().unwrap(),
            ],
        );
        run_git(
            &base,
            &["clone", "-q", "--bare", &src_url, full.to_str().unwrap()],
        );

        assert!(
            !write_commit_graph_incremental(shallow.to_str().unwrap()),
            "shallow repo must skip incremental commit-graph write"
        );
        assert!(
            write_commit_graph_incremental(full.to_str().unwrap()),
            "full repo must succeed incremental split commit-graph write"
        );
        assert!(
            full.join("objects/info/commit-graphs/commit-graph-chain")
                .is_file(),
            "split commit-graph chain must exist on full repo"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pinned_git_forwards_trusted_cred_and_opt_in_proxy_while_blocking_rewrites() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        if let Ok(mode) = std::env::var("GRAFT_TEST_TRUSTED_NETCFG_MODE") {
            let port = std::env::var("GRAFT_TEST_NETCFG_PORT").unwrap();
            let _ = ls_remote_heads(&format!("http://localhost:{port}/o/r.git"));
            assert!(
                mode == "cred" || mode == "proxy",
                "unexpected child mode {mode}"
            );
            return;
        }

        let base = std::env::temp_dir().join(format!(
            "graft-netcfg-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&base).unwrap();

        // Part A: default mode blocks global insteadOf & proxy while forwarding credential.*.helper.
        let cred_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        cred_listener.set_nonblocking(true).unwrap();
        let cred_port = cred_listener.local_addr().unwrap().port();
        let got_auth = Arc::new(Mutex::new(String::new()));
        let reqs = Arc::new(Mutex::new(0usize));
        let got_auth_t = Arc::clone(&got_auth);
        let reqs_t = Arc::clone(&reqs);
        let cred_srv = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            let mut handled = 0usize;
            while handled < 2 && std::time::Instant::now() < deadline {
                match cred_listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 4096];
                        let n = s.read(&mut buf).unwrap_or(0);
                        let raw = String::from_utf8_lossy(&buf[..n]);
                        *reqs_t.lock().unwrap() += 1;
                        handled += 1;
                        let auth = raw.lines().find_map(|ln| {
                            let (k, v) = ln.split_once(':')?;
                            k.eq_ignore_ascii_case("authorization")
                                .then(|| v.trim().to_ascii_lowercase())
                        });
                        if let Some(a) = auth {
                            *got_auth_t.lock().unwrap() = a;
                            let _ = s.write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            );
                        } else {
                            let _ = s.write_all(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        let helper_script = base.join("cred-helper.sh");
        fs::write(
            &helper_script,
            "#!/bin/sh\ntest \"$1\" = get && printf 'username=grafttest\\npassword=cred-ok\\n'\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&helper_script).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&helper_script, perms).unwrap();
        }
        let cred_cfg = base.join("cred.gitconfig");
        fs::write(
            &cred_cfg,
            format!(
                "[url \"http://127.0.0.1:1/\"]\n\tinsteadOf = http://localhost:\n\
                 [http \"http://localhost:\"]\n\tproxy = http://127.0.0.1:1\n\
                 [credential \"http://localhost:{cred_port}\"]\n\thelper =\n\
                 \thelper = {}\n",
                helper_script.display()
            ),
        )
        .unwrap();
        let out_a = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gitexec::tests::pinned_git_forwards_trusted_cred_and_opt_in_proxy_while_blocking_rewrites",
                "--nocapture",
            ])
            .env("GRAFT_TEST_TRUSTED_NETCFG_MODE", "cred")
            .env("GRAFT_TEST_NETCFG_PORT", cred_port.to_string())
            .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
            .env("GIT_CONFIG_GLOBAL", &cred_cfg)
            .env_remove("GRAFT_ALLOW_PROXY_UPSTREAM")
            .output()
            .unwrap();
        cred_srv.join().unwrap();
        assert!(
            out_a.status.success(),
            "cred child failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out_a.stdout),
            String::from_utf8_lossy(&out_a.stderr)
        );
        assert_eq!(
            *reqs.lock().unwrap(),
            2,
            "both 401 and auth retry must hit direct server"
        );
        assert_eq!(
            *got_auth.lock().unwrap(),
            "basic z3jhznr0zxn0omnyzwqtb2s=",
            "global credential helper must survive pinned isolation"
        );

        // Part B: GRAFT_ALLOW_PROXY_UPSTREAM=1 forwards included proxy config while blocking insteadOf.
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        proxy_listener.set_nonblocking(true).unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        let proxy_hit = Arc::new(AtomicBool::new(false));
        let proxy_hit_t = Arc::clone(&proxy_hit);
        let proxy_srv = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while std::time::Instant::now() < deadline {
                match proxy_listener.accept() {
                    Ok((mut s, _)) => {
                        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf);
                        proxy_hit_t.store(true, Ordering::SeqCst);
                        let _ = s.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                        break;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    Err(_) => break,
                }
            }
        });
        let inc_cfg = base.join("egress-git.conf");
        let proxy_cfg = base.join("proxy.gitconfig");
        let target_port = 9u16;
        fs::write(
            &inc_cfg,
            format!(
                "[http \"http://localhost:{target_port}/\"]\n\tproxy = http://127.0.0.1:{proxy_port}\n"
            ),
        )
        .unwrap();
        fs::write(
            &proxy_cfg,
            format!(
                "[include]\n\tpath = {}\n\
                 [url \"http://127.0.0.1:1/\"]\n\tinsteadOf = http://localhost:\n",
                inc_cfg.display()
            ),
        )
        .unwrap();
        let out_b = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "gitexec::tests::pinned_git_forwards_trusted_cred_and_opt_in_proxy_while_blocking_rewrites",
                "--nocapture",
            ])
            .env("GRAFT_TEST_TRUSTED_NETCFG_MODE", "proxy")
            .env("GRAFT_TEST_NETCFG_PORT", target_port.to_string())
            .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
            .env("GRAFT_ALLOW_PROXY_UPSTREAM", "1")
            .env("GIT_CONFIG_GLOBAL", &proxy_cfg)
            .env_remove("NO_PROXY")
            .env_remove("no_proxy")
            .output()
            .unwrap();
        proxy_srv.join().unwrap();
        assert!(
            out_b.status.success(),
            "proxy child failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out_b.stdout),
            String::from_utf8_lossy(&out_b.stderr)
        );
        assert!(
            proxy_hit.load(Ordering::SeqCst),
            "included egress proxy must be forwarded when GRAFT_ALLOW_PROXY_UPSTREAM=1"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn batch_missing_and_ephemeral_read_through_prune() {
        let dir = std::env::temp_dir().join(format!(
            "graft-rt-prune-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let bare = dir.join("repo.git");
        let work = dir.join("work");
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&work).unwrap();
        let git = |cwd: &Path, args: &[&str]| {
            let out = Command::new("git")
                .current_dir(cwd)
                .args(args)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8_lossy(&out.stdout).trim().to_string()
        };
        git(&bare, &["init", "--bare", "-b", "main"]);
        git(&work, &["init", "-b", "main"]);
        git(&work, &["config", "user.name", "t"]);
        git(&work, &["config", "user.email", "t@local"]);
        fs::write(work.join("a"), "1\n").unwrap();
        git(&work, &["add", "."]);
        git(&work, &["commit", "-m", "c1"]);
        let c1 = git(&work, &["rev-parse", "HEAD"]);
        git(&work, &["push", bare.to_str().unwrap(), "main"]);

        let bare_str = bare.to_str().unwrap();
        let missing_oid = "f".repeat(40);
        assert_eq!(
            batch_missing_objects(bare_str, &[c1.clone(), missing_oid.clone()]),
            vec![missing_oid]
        );
        assert_eq!(
            batch_missing_refs(
                bare_str,
                &[
                    "refs/heads/main".to_string(),
                    "refs/pull/99/merge".to_string()
                ]
            ),
            vec!["refs/pull/99/merge".to_string()]
        );

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let old_pin = format!("refs/graft/ondemand/100-{c1}");
        let fresh_pin = format!("refs/graft/ondemand/{now}-{c1}");
        git(&bare, &["update-ref", &old_pin, &c1]);
        git(&bare, &["update-ref", &fresh_pin, &c1]);
        git(&bare, &["update-ref", "refs/pull/1/merge", &c1]);
        git(&bare, &["update-ref", "refs/pull/2/merge", &c1]);
        git(
            &bare,
            &["update-ref", "refs/graft/train/batch/abc123def456", &c1],
        );

        let pruned = prune_ephemeral_read_through_refs(bare_str, 3600, 1);
        assert_eq!(
            pruned, 2,
            "must prune 1 expired ondemand pin + 1 overflow pull ref without evicting train batch"
        );
        assert!(batch_missing_refs(bare_str, &[old_pin]).len() == 1);
        assert!(batch_missing_refs(bare_str, &[fresh_pin]).is_empty());
        assert!(
            batch_missing_refs(
                bare_str,
                &["refs/graft/train/batch/abc123def456".to_string()]
            )
            .is_empty(),
            "train batch refs must have an independent cap from refs/pull/*"
        );
        assert!(batch_missing_refs(bare_str, &["refs/heads/main".to_string()]).is_empty());

        // Idle maintain guard: false before maintain -> true immediately after -> false on new write.
        assert!(!maintain_odb_is_idle(bare_str));
        let _ = maintain_odb(bare_str).unwrap();
        assert!(maintain_odb_is_idle(bare_str));
        git(&bare, &["update-ref", "refs/heads/extra", &c1]);
        assert!(!maintain_odb_is_idle(bare_str));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dir_disk_bytes_excludes_symlinks_and_handles_missing_entries() {
        let base = std::env::temp_dir().join(format!(
            "graft-dir-bytes-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("root");
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(root.join("a.bin"), vec![1u8; 100]).unwrap();
        fs::write(sub.join("b.bin"), vec![2u8; 250]).unwrap();
        fs::write(base.join("outside.bin"), vec![3u8; 4096]).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink("..", sub.join("loop_parent")).unwrap();
            symlink(".", sub.join("loop_self")).unwrap();
            symlink("../outside.bin", root.join("link_outside")).unwrap();
            symlink("/nonexistent/graft-missing-target", root.join("dangling")).unwrap();
            let root_link = base.join("root_link");
            symlink(&root, &root_link).unwrap();
            assert_eq!(dir_disk_bytes(&root_link.display().to_string()), 0);
        }

        let root_str = root.display().to_string();
        assert_eq!(dir_disk_bytes(&root_str), 350);
        assert_eq!(dir_disk_bytes("/nonexistent/graft-missing-root"), 0);

        let churn_dir = sub.clone();
        let writer = std::thread::spawn(move || {
            for i in 0..80 {
                let p = churn_dir.join(format!("transient-{i}.tmp"));
                let _ = fs::write(&p, b"0123456789");
                let _ = fs::remove_file(&p);
            }
        });
        for _ in 0..40 {
            assert!(dir_disk_bytes(&root_str) >= 350);
        }
        writer.join().unwrap();
        assert_eq!(dir_disk_bytes(&root_str), 350);
        let _ = fs::remove_dir_all(&base);
    }
}
