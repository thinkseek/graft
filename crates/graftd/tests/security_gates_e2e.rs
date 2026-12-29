//! Mandatory deterministic V2 E2E proofs for Wave 1 security gates:
//!
//! * #16 Organization AuthN/AuthZ, server-bound principal, anti-spoof.
//! * #29 Removal of `-o allow-protected=true`; RBAC + one-time approvals.
//! * #30 Full streaming quarantine scan, blob budget, custom rules, excludes.
//!
//! These tests exercise the real compiled `graftd` binary, the real `git` CLI
//! and real HTTP endpoints — no mocking of the security wiring.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("local_addr")
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graftd-sec-{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&base).expect("create scratch dir");
        Self(base)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn spawn(args: &[&str], addr: SocketAddr, log: &Path, allow_local_upstream: bool) -> Self {
        let log_file = fs::File::create(log).expect("create daemon log");
        let mut cmd = Command::new(graftd_bin());
        cmd.args(args)
            // Verify the compiled-in CLI default rather than a host env override.
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_UPSTREAM_TOKEN")
            .env_remove("GRAFT_UPSTREAM_ALLOWED_HOSTS")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env("NO_PROXY", "127.0.0.1,localhost,::1")
            .env("no_proxy", "127.0.0.1,localhost,::1")
            // Synthetic token used to prove push_upstream never leaks it to an
            // arbitrary non-allowlisted HTTP host.
            .env("GITHUB_TOKEN", "ghp_E2E_EXFIL_PROBE_TOKEN");
        if allow_local_upstream {
            cmd.env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1");
        } else {
            cmd.env_remove("GRAFT_ALLOW_LOCAL_UPSTREAM");
        }
        let child = cmd
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        let guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("graftd failed healthz on {addr}; see {}", log.display());
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type RawResponse = (u16, Vec<(String, String)>, Vec<u8>);

/// Minimal HTTP/1.1 call returning `(status, lowercased-header-pairs, body)`.
fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    authorization: Option<&str>,
    body: &[u8],
) -> Result<RawResponse, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(60)));
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(auth) = authorization {
        head.push_str(&format!("Authorization: {auth}\r\n"));
    }
    for (k, v) in extra_headers {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|e| format!("write: {e}"))?;
    let mut buf = Vec::new();
    stream
        .read_to_end(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response")?;
    let hdr = String::from_utf8_lossy(&buf[..split]);
    let status = hdr
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1)?.parse::<u16>().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in hdr.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    Ok((status, headers, buf[split + 4..].to_vec()))
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn api_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    value: Option<&Value>,
) -> (u16, Value, Vec<(String, String)>) {
    let body = value
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let auth = token.map(bearer);
    let (code, headers, raw) = http_call(
        addr,
        method,
        path,
        &[("Content-Type", "application/json")],
        auth.as_deref(),
        &body,
    )
    .expect("http call");
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw)}));
    (code, parsed, headers)
}

fn sha256_hex(raw: &str) -> String {
    hex::encode_lower(&Sha256::digest(raw.as_bytes()))
}

// Tiny local hex encoder to avoid an extra dev-dependency.
mod hex {
    pub fn encode_lower(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }
}

#[derive(Clone)]
struct TokenSet {
    reader: String,
    writer: String,
    maintainer: String,
    admin: String,
}

impl TokenSet {
    fn write_tokens_file(&self, dir: &Path) -> PathBuf {
        let now = "2026-01-01T00:00:00Z";
        let record = |id: &str, raw: &str, login: &str, kind: &str, role: &str, repos: Value| {
            json!({
                "id": id,
                "token_sha256": sha256_hex(raw),
                "principal": {"kind": kind, "login": login, "role": role},
                "role": role,
                "repos": repos,
                "status": "active",
                "created_at": now,
            })
        };
        let tokens = json!([
            record(
                "tok-reader",
                &self.reader,
                "reader-bot",
                "human",
                "read",
                json!([])
            ),
            record(
                "tok-writer",
                &self.writer,
                "writer-agent",
                "agent",
                "write",
                json!([])
            ),
            record(
                "tok-maint",
                &self.maintainer,
                "maint-bot",
                "human",
                "maintainer",
                json!([])
            ),
            record(
                "tok-admin",
                &self.admin,
                "root-admin-api",
                "human",
                "admin",
                json!([])
            ),
        ]);
        let path = dir.join("tokens.json");
        fs::write(&path, serde_json::to_vec_pretty(&tokens).unwrap()).unwrap();
        path
    }
}

fn spawn_strict_with_local_upstream(
    scratch: &ScratchDir,
    tokens: &TokenSet,
    allow_local_upstream: bool,
) -> (SocketAddr, DaemonGuard, PathBuf) {
    let addr = free_addr();
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let tokens_file = tokens.write_tokens_file(scratch.path());
    let log = scratch.path().join("graftd.log");
    // Deliberately omit `--auth-mode`: the production CLI default must be
    // strict (#16), and the harness scrubs GRAFT_AUTH_MODE so the compiled
    // default is what is exercised.
    let guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_file.to_str().unwrap(),
            "--maintenance-interval",
            "0",
        ],
        addr,
        &log,
        allow_local_upstream,
    );
    (addr, guard, data_dir)
}

fn spawn_strict(scratch: &ScratchDir, tokens: &TokenSet) -> (SocketAddr, DaemonGuard, PathBuf) {
    spawn_strict_with_local_upstream(scratch, tokens, false)
}

fn git_cmd(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .args(args)
        .output()
        .expect("run git")
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = git_cmd(cwd, args);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_stderr(cwd: &Path, args: &[&str]) -> String {
    let out = git_cmd(cwd, args);
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn init_work(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "sec-e2e"]);
    git_ok(dir, &["config", "user.email", "sec@localhost"]);
    dir.to_path_buf()
}

/// URL embedding a token as the Basic username (empty password) — our parser
/// accepts the username as the token.
fn auth_url(addr: SocketAddr, owner: &str, repo: &str, token: &str) -> String {
    format!(
        "http://{token}@127.0.0.1:{}/{owner}/{repo}.git",
        addr.port()
    )
}

fn bare_repo(data_dir: &Path, owner: &str, repo: &str) -> PathBuf {
    data_dir
        .join("dp-repos")
        .join(owner)
        .join(repo)
        .join("repo.git")
}

fn create_repo(
    addr: SocketAddr,
    admin: &str,
    owner: &str,
    repo: &str,
    extra: Option<Value>,
) -> Value {
    let mut body =
        json!({"owner": owner, "name": repo, "default_branch": "main", "mode": "primary"});
    if let Some(extra) = extra
        && let (Some(obj), Some(add)) = (body.as_object_mut(), extra.as_object())
    {
        for (k, v) in add {
            obj.insert(k.clone(), v.clone());
        }
    }
    let (code, value, _) = api_json(addr, "POST", "/api/v1/repos", Some(admin), Some(&body));
    assert_eq!(code, 201, "create repo {owner}/{repo} failed: {value}");
    value
}

fn seed_main(work: &Path, url: &str) {
    fs::write(work.join("README.md"), "base\n").unwrap();
    git_ok(work, &["add", "."]);
    git_ok(work, &["commit", "-m", "initial base"]);
    git_ok(work, &["push", url, "main"]);
}

// ---------------------------------------------------------------------------
// #16
// ---------------------------------------------------------------------------

#[test]
fn test_issue16_authn_authz_principal_binding_and_anti_spoof() {
    let scratch = ScratchDir::new("i16");
    let tokens = TokenSet {
        reader: "sec16-reader-token-0001".into(),
        writer: "sec16-writer-token-0002".into(),
        maintainer: "sec16-maint-token-0003".into(),
        admin: "sec16-admin-token-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);

    // healthz is public.
    let (code, _, _) = http_call(addr, "GET", "/healthz", &[], None, &[]).unwrap();
    assert_eq!(code, 200);

    // Unauthenticated API -> 401 with WWW-Authenticate Basic.
    let (code, _body, headers) = api_json(addr, "GET", "/api/v1/repos", None, None);
    assert_eq!(code, 401);
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "www-authenticate" && v.contains("Basic")),
        "expected WWW-Authenticate Basic header, got {headers:?}"
    );

    // Create repo with admin token.
    create_repo(addr, &tokens.admin, "nwverse", "sec16", None);

    // Unauthenticated real git info/refs -> 401 + WWW-Authenticate.
    let info_path = "/nwverse/sec16.git/info/refs?service=git-upload-pack";
    let (code, headers, _) = http_call(addr, "GET", info_path, &[], None, &[]).unwrap();
    assert_eq!(code, 401, "unauth git info/refs must be 401");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "www-authenticate" && v.contains("Basic"))
    );

    // Real `git ls-remote` without credentials fails (terminal prompt off).
    let probe = init_work(&scratch.path().join("probe"));
    let noauth_url = format!("http://127.0.0.1:{}/nwverse/sec16.git", addr.port());
    let err = git_stderr(&probe, &["ls-remote", &noauth_url]);
    assert!(
        err.contains("401")
            || err.to_ascii_lowercase().contains("auth")
            || err.contains("Username")
            || err.contains("prompt"),
        "unauth ls-remote should fail with auth error: {err}"
    );

    // Seed main with the writer token.
    let work = init_work(&scratch.path().join("work"));
    let writer_url = auth_url(addr, "nwverse", "sec16", &tokens.writer);
    seed_main(&work, &writer_url);

    // Reader can clone (Read).
    let clone_dir = scratch.path().join("clone-reader");
    let reader_url = auth_url(addr, "nwverse", "sec16", &tokens.reader);
    let clone_out = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .args(["clone", &reader_url, clone_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "reader clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    assert!(clone_dir.join("README.md").exists());

    // Reader is rejected on push (403).
    fs::write(clone_dir.join("reader.txt"), "x\n").unwrap();
    git_ok(&clone_dir, &["config", "user.name", "r"]);
    git_ok(&clone_dir, &["config", "user.email", "r@x"]);
    git_ok(&clone_dir, &["add", "."]);
    git_ok(&clone_dir, &["commit", "-m", "reader attempt"]);
    let push_err = git_stderr(
        &clone_dir,
        &["push", &reader_url, "HEAD:refs/heads/reader-branch"],
    );
    assert!(
        push_err.contains("403")
            || push_err.contains("forbidden")
            || push_err.contains("Forbidden"),
        "reader push must be 403: {push_err}"
    );

    // Reader write REST endpoint -> 403.
    let (code, _, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/sec16/leases",
        Some(&tokens.reader),
        Some(&json!({"scope_kind":"issue","scope_value":"1"})),
    );
    assert_eq!(code, 403, "reader lease POST must be 403");

    // Reader read REST -> 200.
    let (code, _v, _) = api_json(addr, "GET", "/api/v1/repos", Some(&tokens.reader), None);
    assert_eq!(code, 200);

    // Anti-spoof: writer token + forged X-Graft-Actor: root-admin.
    git_ok(&work, &["checkout", "-b", "feat/antispam"]);
    fs::write(work.join("agent-change.txt"), "written by real writer\n").unwrap();
    git_ok(&work, &["add", "agent-change.txt"]);
    git_ok(&work, &["commit", "-m", "agent change"]);
    let spoof_err = git_stderr(
        &work,
        &[
            "-c",
            "http.extraHeader=X-Graft-Actor: root-admin",
            "push",
            writer_url.as_str(),
            "feat/antispam",
        ],
    );
    assert!(
        !spoof_err.contains("REJECT"),
        "anti-spoof writer push should succeed: {spoof_err}"
    );

    // The created Change must bind the token identity, not the forged header.
    let (code, pulls, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/nwverse/sec16/pulls",
        Some(&tokens.writer),
        None,
    );
    assert_eq!(code, 200);
    let arr = pulls.as_array().expect("pulls array");
    assert!(
        !arr.is_empty(),
        "expected the anti-spoof change to be recorded"
    );
    let author_login = arr
        .iter()
        .find_map(|c| c["author"]["login"].as_str().map(str::to_string))
        .unwrap_or_default();
    assert_eq!(
        author_login, "writer-agent",
        "change author must be the token principal, got {author_login}"
    );
    assert_ne!(author_login, "root-admin");

    // Plaintext tokens must never appear in CP state JSON on disk.
    let state_root = data_dir.join("cp-state");
    let mut found_plaintext = false;
    let mut files_scanned = 0;
    fn scan_dir(dir: &Path, needles: &[&str], found: &mut bool, count: &mut usize) {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    scan_dir(&p, needles, found, count);
                } else if p.extension().is_some_and(|x| x == "json") {
                    *count += 1;
                    if let Ok(raw) = fs::read_to_string(&p) {
                        for n in needles {
                            if raw.contains(n) {
                                *found = true;
                            }
                        }
                    }
                }
            }
        }
    }
    scan_dir(
        &state_root,
        &[
            tokens.reader.as_str(),
            tokens.writer.as_str(),
            tokens.maintainer.as_str(),
            tokens.admin.as_str(),
        ],
        &mut found_plaintext,
        &mut files_scanned,
    );
    assert!(files_scanned > 0, "expected CP state JSON files");
    assert!(
        !found_plaintext,
        "plaintext token leaked into CP state JSON under {state_root:?}"
    );
}

// ---------------------------------------------------------------------------
// #29
// ---------------------------------------------------------------------------

#[test]
fn test_issue29_fix_allow_protected_path_bypass_vulnerability() {
    let scratch = ScratchDir::new("i29");
    let tokens = TokenSet {
        reader: "sec29-reader-0001".into(),
        writer: "sec29-writer-0002".into(),
        maintainer: "sec29-maint-0003".into(),
        admin: "sec29-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    // Generic repos default to only `.graft/`; this protection-mechanics test
    // explicitly opts `.github/` into the protected set (the persona-specific
    // defaults are no longer inherited by `nwverse/sec29`).
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "sec29",
        Some(json!({"protected_paths": [".github/"]})),
    );

    let work = init_work(&scratch.path().join("work"));
    let writer_url = auth_url(addr, "nwverse", "sec29", &tokens.writer);
    let maint_url = auth_url(addr, "nwverse", "sec29", &tokens.maintainer);
    seed_main(&work, &writer_url);

    // Writer touches a protected path with the forbidden bypass option.
    git_ok(&work, &["checkout", "-b", "feat/protected"]);
    fs::create_dir_all(work.join(".github/workflows")).unwrap();
    fs::write(work.join(".github/workflows/ci.yml"), "name: ci\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "touch protected ci"]);
    let head_oid = git_ok(&work, &["rev-parse", "HEAD"]);

    let bypass_err = git_stderr(
        &work,
        &[
            "push",
            "-o",
            "allow-protected=true",
            writer_url.as_str(),
            "feat/protected",
        ],
    );
    assert!(
        bypass_err.contains("protected_path"),
        "allow-protected=true must be hard rejected with protected_path: {bypass_err}"
    );

    // Writer cannot issue an approval (403).
    let (code, _, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/sec29/approvals",
        Some(&tokens.writer),
        Some(&json!({"ref":"refs/heads/feat/protected","head_oid":head_oid,"ttl_secs":300})),
    );
    assert_eq!(code, 403, "writer must not issue approvals");

    // Maintainer issues a one-time approval bound to ref+head.
    let (code, appr, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/sec29/approvals",
        Some(&tokens.maintainer),
        Some(
            &json!({"ref":"refs/heads/feat/protected","head_oid":head_oid,"ttl_secs":300,"reason":"ci update"}),
        ),
    );
    assert_eq!(code, 201, "maintainer approval should be created: {appr}");
    let approval_token = appr["token"].as_str().expect("raw approval token once");
    assert!(!approval_token.is_empty());
    assert_eq!(appr["head_oid"], head_oid);
    assert_eq!(appr["ref"], "refs/heads/feat/protected");

    // Writer pushes with the approval token -> succeeds.
    let ok_err = git_stderr(
        &work,
        &[
            "push",
            "-o",
            &format!("approval={approval_token}"),
            writer_url.as_str(),
            "feat/protected",
        ],
    );
    assert!(
        !ok_err.contains("REJECT"),
        "approved push should succeed: {ok_err}"
    );

    // Replay the same approval on a second commit -> rejected.
    fs::write(
        work.join(".github/workflows/ci.yml"),
        "name: ci\n# second\n",
    )
    .unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "second protected change"]);
    let replay_err = git_stderr(
        &work,
        &[
            "push",
            "-o",
            &format!("approval={approval_token}"),
            writer_url.as_str(),
            "feat/protected",
        ],
    );
    assert!(
        replay_err.contains("protected_path"),
        "replayed approval must be rejected: {replay_err}"
    );

    // Maintainer direct push to protected path -> succeeds without approval.
    git_ok(&work, &["checkout", "main"]);
    git_ok(&work, &["checkout", "-b", "maint/direct"]);
    fs::create_dir_all(work.join(".github/workflows")).unwrap();
    fs::write(
        work.join(".github/workflows/release.yml"),
        "name: release\n",
    )
    .unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "maintainer protected edit"]);
    let direct_err = git_stderr(&work, &["push", maint_url.as_str(), "maint/direct"]);
    assert!(
        !direct_err.contains("REJECT"),
        "maintainer direct protected push should succeed: {direct_err}"
    );

    // Approval digest must not be the raw token anywhere in state (recursive).
    fn scan_approval_leak(dir: &Path, needle: &str, leaked: &mut bool, count: &mut usize) {
        if let Ok(entries) = fs::read_dir(dir) {
            for e in entries.flatten() {
                let p = e.path();
                if p.is_dir() {
                    scan_approval_leak(&p, needle, leaked, count);
                } else if p.extension().is_some_and(|x| x == "json") {
                    *count += 1;
                    if let Ok(s) = fs::read_to_string(&p)
                        && s.contains(needle)
                    {
                        *leaked = true;
                    }
                }
            }
        }
    }
    let state_root = data_dir.join("cp-state");
    let mut leaked = false;
    let mut files_scanned = 0;
    scan_approval_leak(&state_root, approval_token, &mut leaked, &mut files_scanned);
    assert!(files_scanned > 0, "expected CP state JSON files");
    assert!(!leaked, "raw approval token persisted to CP state");
}

// ---------------------------------------------------------------------------
// #30
// ---------------------------------------------------------------------------

#[test]
fn test_issue30_quarantine_full_commit_scan_and_binary_size_guard() {
    let scratch = ScratchDir::new("i30");
    let tokens = TokenSet {
        reader: "sec30-reader-0001".into(),
        writer: "sec30-writer-0002".into(),
        maintainer: "sec30-maint-0003".into(),
        admin: "sec30-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);

    // --- (a) 105 commits, oldest carries the AI trailer -------------------
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "deep-scan",
        Some(json!({"reject_ai_trailer": true})),
    );
    let work = init_work(&scratch.path().join("deep"));
    let url = auth_url(addr, "nwverse", "deep-scan", &tokens.writer);
    seed_main(&work, &url);
    git_ok(&work, &["checkout", "-b", "deep/branch"]);

    let mut trailer_oid = String::new();
    for i in 1..=105u32 {
        fs::write(work.join("progress.txt"), format!("line {i}\n")).unwrap();
        git_ok(&work, &["add", "progress.txt"]);
        if i == 1 {
            git_ok(
                &work,
                &[
                    "commit",
                    "-m",
                    "oldest commit beyond the old 100 cap\n\nCo-Authored-By: Claude <claude@anthropic.com>",
                ],
            );
            trailer_oid = git_ok(&work, &["rev-parse", "HEAD"]);
        } else {
            git_ok(&work, &["commit", "-m", &format!("progress {i}")]);
        }
    }
    assert_eq!(trailer_oid.len(), 40);

    let deep_err = git_stderr(&work, &["push", url.as_str(), "deep/branch"]);
    assert!(
        deep_err.contains("ai_trailer"),
        "105-commit push with trailer in oldest commit must be rejected (ai_trailer): {deep_err}"
    );

    // The rejected commit object must not exist in the bare ODB.
    let bare = bare_repo(&data_dir, "nwverse", "deep-scan");
    let check = Command::new("git")
        .arg("--git-dir")
        .arg(&bare)
        .args(["cat-file", "-e", &trailer_oid])
        .output()
        .unwrap();
    assert!(
        !check.status.success(),
        "rejected trailer commit {trailer_oid} must not be migrated into bare ODB"
    );

    // --- (b) oversized blob -------------------------------------------------
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "blob-guard",
        Some(json!({"max_blob_bytes": 65536})),
    );
    let bwork = init_work(&scratch.path().join("blob"));
    let burl = auth_url(addr, "nwverse", "blob-guard", &tokens.writer);
    seed_main(&bwork, &burl);
    git_ok(&bwork, &["checkout", "-b", "big/blob"]);
    let big = vec![0xABu8; 100 * 1024]; // 100 KiB > 64 KiB
    fs::write(bwork.join("big.bin"), &big).unwrap();
    git_ok(&bwork, &["add", "big.bin"]);
    git_ok(&bwork, &["commit", "-m", "add large binary"]);
    let blob_oid = git_ok(&bwork, &["rev-parse", "HEAD:big.bin"]);
    let blob_err = git_stderr(&bwork, &["push", burl.as_str(), "big/blob"]);
    assert!(
        blob_err.contains("blob_too_large"),
        "oversized blob must be rejected with blob_too_large: {blob_err}"
    );
    assert!(
        blob_err.contains("/artifacts"),
        "blob rejection must guide upload to /artifacts: {blob_err}"
    );
    let bbare = bare_repo(&data_dir, "nwverse", "blob-guard");
    let bcheck = Command::new("git")
        .arg("--git-dir")
        .arg(&bbare)
        .args(["cat-file", "-e", &blob_oid])
        .output()
        .unwrap();
    assert!(
        !bcheck.status.success(),
        "rejected oversized blob must not be in ODB"
    );

    // --- (c) custom rule + exclude whitelist -------------------------------
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "custom-rules",
        Some(json!({
            "custom_rules": [
                {"id": "custom-secret", "pattern": "CUSTOMSECRET-[A-Z0-9]{8}", "description": "test rule"}
            ],
            "scan_exclude_globs": ["vendor/**"]
        })),
    );
    let cwork = init_work(&scratch.path().join("rules"));
    let curl = auth_url(addr, "nwverse", "custom-rules", &tokens.writer);
    seed_main(&cwork, &curl);

    // Matching pattern in a normal path -> rejected.
    git_ok(&cwork, &["checkout", "-b", "rule/hit"]);
    fs::write(cwork.join("secret.txt"), "token=CUSTOMSECRET-ABCD1234\n").unwrap();
    git_ok(&cwork, &["add", "."]);
    git_ok(&cwork, &["commit", "-m", "add custom secret"]);
    let rule_err = git_stderr(&cwork, &["push", curl.as_str(), "rule/hit"]);
    assert!(
        rule_err.contains("custom_rule") && rule_err.contains("custom-secret"),
        "custom rule hit must be rejected: {rule_err}"
    );

    // Same pattern under an excluded glob -> allowed.
    git_ok(&cwork, &["checkout", "main"]);
    git_ok(&cwork, &["checkout", "-b", "rule/excluded"]);
    fs::create_dir_all(cwork.join("vendor")).unwrap();
    fs::write(
        cwork.join("vendor/whitelisted.txt"),
        "token=CUSTOMSECRET-ABCD1234\n",
    )
    .unwrap();
    git_ok(&cwork, &["add", "."]);
    git_ok(&cwork, &["commit", "-m", "vendor snapshot"]);
    let excl_err = git_stderr(&cwork, &["push", curl.as_str(), "rule/excluded"]);
    assert!(
        !excl_err.contains("REJECT"),
        "pattern under scan_exclude_globs must be allowed: {excl_err}"
    );

    // Quoted Git diff headers must be unquoted before exclude matching: the
    // excluded vendor path followed by a C-quoted evil filename must NOT
    // inherit the excluded path and must be rejected by the custom rule.
    git_ok(&cwork, &["checkout", "main"]);
    git_ok(&cwork, &["checkout", "-b", "rule/quoted"]);
    fs::create_dir_all(cwork.join("vendor")).unwrap();
    fs::write(
        cwork.join("vendor/whitelisted.txt"),
        "token=CUSTOMSECRET-ABCD1234\n",
    )
    .unwrap();
    fs::write(cwork.join("zz\"evil.txt"), "token=CUSTOMSECRET-ABCD1234\n").unwrap();
    git_ok(&cwork, &["add", "."]);
    git_ok(&cwork, &["commit", "-m", "quoted filename bypass attempt"]);
    let quoted_err = git_stderr(&cwork, &["push", curl.as_str(), "rule/quoted"]);
    assert!(
        quoted_err.contains("custom_rule") && quoted_err.contains("custom-secret"),
        "C-quoted diff header must not bypass scan_exclude_globs: {quoted_err}"
    );
}

#[test]
fn test_audit40_write_token_privileged_create_and_upstream_token_not_exfiltrated() {
    let scratch = ScratchDir::new("audit40-token");
    let tokens = TokenSet {
        reader: "a40-reader-token-0001".into(),
        writer: "a40-writer-token-0002".into(),
        maintainer: "a40-maint-token-0003".into(),
        admin: "a40-admin-token-0004".into(),
    };
    let (addr, _guard, _data_dir) = spawn_strict(&scratch, &tokens);

    // Plain primary repo creation remains allowed for Write.
    let plain = serde_json::json!({
        "owner": "nwverse", "name": "a40-plain", "default_branch": "main", "mode": "primary"
    });
    let (code, body, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.writer),
        Some(&plain),
    );
    assert_eq!(code, 201, "Write may create plain repo: {body}");

    // Supplying upstream_url requires Maintainer+; Write gets 403.
    let (code, body, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.writer),
        Some(&json!({
            "owner": "nwverse",
            "name": "a40-write-upstream",
            "mode": "shadow_read_only",
            "upstream_url": "https://github.com/nwverse/nope.git"
        })),
    );
    assert_eq!(
        code, 403,
        "Write must not create repo with upstream_url: {body}"
    );
    assert!(
        body.to_string().contains("maintainer"),
        "403 body must mention maintainer gate: {body}"
    );

    // Local transports are rejected by default for Admin too (daemon has no
    // GRAFT_ALLOW_LOCAL_UPSTREAM opt-in).
    let (code, body, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({
            "owner": "nwverse",
            "name": "a40-local-upstream",
            "mode": "shadow_read_only",
            "upstream_url": "file:///tmp/upstream.git"
        })),
    );
    assert_eq!(
        code, 400,
        "file:// upstream must be rejected by default: {body}"
    );

    // Loopback HTTP upstreams require the explicit test opt-in; spawn a
    // second daemon with GRAFT_ALLOW_LOCAL_UPSTREAM=1 for the exfil proof.
    let exfil_scratch = ScratchDir::new("audit40-exfil");
    let (exfil_addr, _exfil_guard, _exfil_data) =
        spawn_strict_with_local_upstream(&exfil_scratch, &tokens, true);

    // Arbitrary HTTP listener that captures whatever push_upstream sends.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
    let laddr = listener.local_addr().expect("listener addr");
    let captured = Arc::new(Mutex::new(String::new()));
    let stop = Arc::new(AtomicBool::new(false));
    {
        let captured = Arc::clone(&captured);
        let stop = Arc::clone(&stop);
        std::thread::spawn(move || {
            let _ = listener.set_nonblocking(true);
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
                        let mut buf: Vec<u8> = Vec::new();
                        let mut chunk = [0u8; 1024];
                        loop {
                            match stream.read(&mut chunk) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&chunk[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192
                                    {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        captured
                            .lock()
                            .unwrap()
                            .push_str(&String::from_utf8_lossy(&buf));
                        let _ = stream.write_all(
                            b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
    }

    let upstream_url = format!("http://{laddr}/upstream.git");
    create_repo(
        exfil_addr,
        &tokens.admin,
        "nwverse",
        "a40-exfil",
        Some(json!({
            "mode": "shadow_write_through",
            "upstream_url": upstream_url,
        })),
    );
    let work = init_work(&exfil_scratch.path().join("exfil-work"));
    let url = auth_url(exfil_addr, "nwverse", "a40-exfil", &tokens.writer);
    git_ok(&work, &["checkout", "-b", "feat/exfil"]);
    fs::write(work.join("probe.txt"), "hello\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "probe upstream push"]);
    let push_stderr = git_stderr(&work, &["push", url.as_str(), "feat/exfil"]);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && captured.lock().unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(25));
    }
    stop.store(true, Ordering::SeqCst);
    let raw = captured.lock().unwrap().clone();
    assert!(
        !raw.is_empty(),
        "expected upstream git client to contact listener; push stderr: {push_stderr}"
    );
    assert!(
        raw.contains("GET /upstream.git/info/refs"),
        "unexpected listener request: {raw}"
    );
    assert!(
        !raw.to_ascii_lowercase().contains("authorization"),
        "server bearer token leaked to arbitrary upstream host: {raw}"
    );
    assert!(
        !raw.contains("ghp_E2E_EXFIL_PROBE_TOKEN"),
        "GITHUB_TOKEN leaked to arbitrary upstream host: {raw}"
    );
}

#[test]
fn test_audit40_reserved_refs_and_default_branch_delete_are_rejected() {
    let scratch = ScratchDir::new("audit40-refs");
    let tokens = TokenSet {
        reader: "a40r-reader-token-0001".into(),
        writer: "a40r-writer-token-0002".into(),
        maintainer: "a40r-maint-token-0003".into(),
        admin: "a40r-admin-token-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    create_repo(addr, &tokens.admin, "nwverse", "refguard", None);
    let work = init_work(&scratch.path().join("refs-work"));
    let url = auth_url(addr, "nwverse", "refguard", &tokens.writer);
    seed_main(&work, &url);
    let main_oid = git_ok(&work, &["rev-parse", "HEAD"]);

    for reserved in [
        "refs/graft/cob/quorum_cert/term-1",
        "refs/changes/1/head",
        "refs/pull/1/head",
    ] {
        let err = git_stderr(&work, &["push", url.as_str(), &format!("HEAD:{reserved}")]);
        assert!(
            err.contains("REJECT"),
            "push to reserved ref {reserved} must be rejected: {err}"
        );
    }

    let del_err = git_stderr(&work, &["push", url.as_str(), "--delete", "main"]);
    assert!(
        del_err.contains("REJECT") && del_err.contains("maintainer"),
        "Write delete of default branch must be rejected: {del_err}"
    );

    let bare = bare_repo(&data_dir, "nwverse", "refguard");
    let main_check = Command::new("git")
        .arg("--git-dir")
        .arg(&bare)
        .args(["rev-parse", "--verify", "refs/heads/main"])
        .output()
        .unwrap();
    assert!(
        main_check.status.success(),
        "default branch must survive delete"
    );
    assert_eq!(String::from_utf8_lossy(&main_check.stdout).trim(), main_oid);
    for reserved in [
        "refs/graft/cob/quorum_cert/term-1",
        "refs/changes/1/head",
        "refs/pull/1/head",
    ] {
        let check = Command::new("git")
            .arg("--git-dir")
            .arg(&bare)
            .args(["rev-parse", "--verify", "--quiet", reserved])
            .output()
            .unwrap();
        assert!(
            !check.status.success(),
            "reserved ref {reserved} must not exist in bare ODB"
        );
    }
}
