//! Mandatory real-binary E2E for the decentralized `PeerReconcile` state machine.
//!
//! Every test drives the REAL compiled `graftd` daemon, the REAL `graft` CLI
//! and REAL `git` against local bare peer repositories. No Git operation is
//! mocked. The four proofs cover:
//!
//! 1. Primary land (`refs/for/main` -> attest -> land) async-converges the peer
//!    with byte-identical SHA and repeated syncs never roll main back; the CLI
//!    works; `shadow_write_through` land is rejected with 400.
//! 2. A peer-ahead commit is CAS fast-forwarded into Graft (`peer_ahead`).
//! 3. Peer outage keeps `/land` decoupled (200) and durably records
//!    `pending_push`; restoring the peer converges exactly.
//! 4. Independent divergence archives the peer OID, mints one idempotent
//!    `peer-diverged-*` change, and landing it produces a 2-parent merge that
//!    contains both sides before the final fast-forward push.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn cargo_target_dir() -> PathBuf {
    if let Ok(d) = std::env::var("CARGO_TARGET_DIR") {
        return PathBuf::from(d);
    }
    graftd_bin()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("target"))
}

fn graft_bin() -> PathBuf {
    let exe_dir = graftd_bin()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    for cand in [
        exe_dir.join("graft"),
        cargo_target_dir().join("debug").join("graft"),
        cargo_target_dir().join("graft"),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from("graft")
}

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("local_addr")
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graftd-peer-{prefix}-{}-{}",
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
    fn spawn(addr: SocketAddr, data: &Path, tokens: &Path, interval: &str, log: &Path) -> Self {
        let log_file = fs::File::create(log).expect("create daemon log");
        let child = Command::new(graftd_bin())
            .args([
                "--role",
                "all-in-one",
                "--listen",
                &addr.to_string(),
                "--data-dir",
                data.to_str().unwrap(),
                "--tokens-file",
                tokens.to_str().unwrap(),
                "--maintenance-interval",
                "0",
                "--shadow-interval",
                interval,
            ])
            .env_remove("GRAFT_AUTH_MODE")
            .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        let guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(30);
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

fn api(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    value: Option<&Value>,
) -> (u16, Value) {
    let body = value
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let auth = token.map(|t| format!("Bearer {t}"));
    let (code, _, raw) = http_call(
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
    (code, parsed)
}

fn sha256_hex(raw: &str) -> String {
    let d = Sha256::digest(raw.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

struct Tokens {
    writer: String,
    maintainer: String,
    admin: String,
}

impl Tokens {
    fn new(tag: &str) -> Self {
        Self {
            writer: format!("peer-{tag}-writer-0002"),
            maintainer: format!("peer-{tag}-maint-0003"),
            admin: format!("peer-{tag}-admin-0004"),
        }
    }

    fn write_file(&self, dir: &Path) -> PathBuf {
        let now = "2026-01-01T00:00:00Z";
        let record = |id: &str, raw: &str, login: &str, role: &str| {
            json!({
                "id": id,
                "token_sha256": sha256_hex(raw),
                "principal": {"kind": "human", "login": login, "role": role},
                "role": role,
                "repos": [],
                "status": "active",
                "created_at": now,
            })
        };
        let tokens = json!([
            record("tok-writer", &self.writer, "peer-writer", "write"),
            record("tok-maint", &self.maintainer, "peer-maint", "maintainer"),
            record("tok-admin", &self.admin, "peer-admin", "admin"),
        ]);
        let path = dir.join("tokens.json");
        fs::write(&path, serde_json::to_vec_pretty(&tokens).unwrap()).unwrap();
        path
    }
}

fn spawn_daemon(
    scratch: &ScratchDir,
    tokens: &Tokens,
    interval: &str,
) -> (SocketAddr, DaemonGuard, PathBuf) {
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let tokens_file = tokens.write_file(scratch.path());
    let log = scratch.path().join("graftd.log");
    let guard = DaemonGuard::spawn(addr, &data, &tokens_file, interval, &log);
    (addr, guard, data)
}

fn git_cmd(cwd: &Path, args: &[&str]) -> Output {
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
    git_ok(dir, &["config", "user.name", "peer-e2e"]);
    git_ok(dir, &["config", "user.email", "peer@localhost"]);
    dir.to_path_buf()
}

fn init_bare(path: &Path) {
    fs::create_dir_all(path).unwrap();
    let out = Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(path)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "init bare {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn bare_git(bare: &Path, args: &[&str]) -> Output {
    Command::new("git")
        .arg("--git-dir")
        .arg(bare)
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(args)
        .output()
        .expect("run bare git")
}

fn bare_ok(bare: &Path, args: &[&str]) -> String {
    let out = bare_git(bare, args);
    assert!(
        out.status.success(),
        "bare git {args:?} in {} failed: {}",
        bare.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn bare_text(bare: &Path, args: &[&str]) -> String {
    let out = bare_git(bare, args);
    assert!(
        out.status.success(),
        "bare text {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).to_string()
}

fn graft_bare(data: &Path, owner: &str, repo: &str) -> PathBuf {
    data.join("dp-repos")
        .join(owner)
        .join(repo)
        .join("repo.git")
}

fn auth_url(addr: SocketAddr, owner: &str, repo: &str, token: &str) -> String {
    format!(
        "http://{token}@127.0.0.1:{}/{owner}/{repo}.git",
        addr.port()
    )
}

fn create_primary(addr: SocketAddr, admin: &str, owner: &str, repo: &str, upstream: Option<&Path>) {
    let mut body =
        json!({"owner": owner, "name": repo, "default_branch": "main", "mode": "primary"});
    if let Some(u) = upstream {
        body["upstream_url"] = json!(u.to_str().unwrap());
    }
    let (code, value) = api(addr, "POST", "/api/v1/repos", Some(admin), Some(&body));
    assert_eq!(code, 201, "create primary {owner}/{repo}: {value}");
}

fn get_peer(addr: SocketAddr, token: &str, owner: &str, repo: &str) -> Value {
    let (code, value) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/peer"),
        Some(token),
        None,
    );
    assert_eq!(code, 200, "get peer: {value}");
    value
}

fn post_peer_sync(addr: SocketAddr, token: &str, owner: &str, repo: &str) -> (u16, Value) {
    api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/peer/sync"),
        Some(token),
        None,
    )
}

fn relation_kind(v: &Value) -> String {
    v.get("relation")
        .and_then(|r| r.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn state_kind(v: &Value) -> String {
    v.get("state")
        .and_then(|s| s.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn find_change_by_head(addr: SocketAddr, token: &str, owner: &str, repo: &str, head: &str) -> i64 {
    let (code, value) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/changes"),
        Some(token),
        None,
    );
    assert_eq!(code, 200, "list changes: {value}");
    let arr = value.as_array().expect("changes array");
    arr.iter()
        .find(|c| c.get("head_oid").and_then(Value::as_str) == Some(head))
        .and_then(|c| c.get("number").and_then(Value::as_i64))
        .unwrap_or_else(|| panic!("no change for head {head}; changes={value}"))
}

fn attest_pass(addr: SocketAddr, token: &str, owner: &str, repo: &str, base: &str, head: &str) {
    let body = json!({
        "check_id": "peer-e2e-smoke",
        "verdict": "pass",
        "base_oid": base,
        "head_oid": head,
        "policy_hash": "",
    });
    let (code, value) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/attestations"),
        Some(token),
        Some(&body),
    );
    assert_eq!(code, 201, "attest pass: {value}");
}

fn land_change(
    addr: SocketAddr,
    token: &str,
    owner: &str,
    repo: &str,
    number: i64,
) -> (u16, Value) {
    api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/changes/{number}/land"),
        Some(token),
        None,
    )
}

fn wait_until(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    f()
}

fn graft_cli(args: &[&str], addr: SocketAddr, token: &str) -> Output {
    let server = format!("http://127.0.0.1:{}", addr.port());
    let mut cmd = Command::new(graft_bin());
    cmd.args(args)
        .args(["--server", &server, "--token", token])
        .env("GRAFT_TERMINAL_PROMPT", "0");
    cmd.output().expect("run graft cli")
}

/// Seed a worktree with one base commit and return its OID.
fn seed_commit(work: &Path, file: &str, content: &str, msg: &str) -> String {
    fs::write(work.join(file), content).unwrap();
    git_ok(work, &["add", "."]);
    git_ok(work, &["commit", "-m", msg]);
    git_ok(work, &["rev-parse", "HEAD"])
}

// ---------------------------------------------------------------------------
// Test 1: primary land -> background async FF -> zero rollback + CLI + SWT 400
// ---------------------------------------------------------------------------

#[test]
fn test_peer_reconcile_primary_land_fast_forward_and_zero_rollback() {
    let scratch = ScratchDir::new("t1");
    let tokens = Tokens::new("t1");
    let (addr, _guard, data) = spawn_daemon(&scratch, &tokens, "1s");

    let owner = "peerorg";
    let repo = "conv";
    let peer = scratch.path().join("peer.git");
    init_bare(&peer);
    create_primary(addr, &tokens.admin, owner, repo, Some(&peer));
    let graft = graft_bare(&data, owner, repo);
    let url = auth_url(addr, owner, repo, &tokens.writer);

    // Common base seeded to peer first, then Graft (avoids racing Graft's instant post-receive peer push).
    let seed = init_work(&scratch.path().join("seed"));
    let base_oid = seed_commit(&seed, "README.md", "base\n", "base");
    let push_p = git_cmd(&seed, &["push", peer.to_str().unwrap(), "main"]);
    assert!(
        push_p.status.success(),
        "bootstrap peer main: {}",
        String::from_utf8_lossy(&push_p.stderr)
    );
    let push_g = git_cmd(&seed, &["push", url.as_str(), "main"]);
    assert!(
        push_g.status.success(),
        "bootstrap graft main: {}",
        String::from_utf8_lossy(&push_g.stderr)
    );
    assert_eq!(bare_ok(&graft, &["rev-parse", "refs/heads/main"]), base_oid);
    assert_eq!(bare_ok(&peer, &["rev-parse", "refs/heads/main"]), base_oid);

    // New commit via refs/for/main -> attest -> land.
    fs::write(seed.join("README.md"), "base\nfeature A\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "feature A"]);
    let feature_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let push_err = git_stderr(&seed, &["push", url.as_str(), "HEAD:refs/for/main"]);
    assert!(!push_err.contains("REJECT"), "refs/for push: {push_err}");

    let n = find_change_by_head(addr, &tokens.writer, owner, repo, &feature_oid);
    attest_pass(
        addr,
        &tokens.maintainer,
        owner,
        repo,
        &base_oid,
        &feature_oid,
    );
    let (land_code, land) = land_change(addr, &tokens.maintainer, owner, repo, n);
    assert_eq!(land_code, 200, "land must succeed: {land}");

    // Background condvar wake must converge the peer to the exact graft tip.
    let converged = wait_until(Duration::from_secs(20), || {
        let g = bare_ok(&graft, &["rev-parse", "refs/heads/main"]);
        let p = bare_ok(&peer, &["rev-parse", "refs/heads/main"]);
        !g.is_empty() && g == p && g != base_oid
    });
    assert!(converged, "background peer sync did not converge");
    let graft_main = bare_ok(&graft, &["rev-parse", "refs/heads/main"]);
    let peer_main = bare_ok(&peer, &["rev-parse", "refs/heads/main"]);
    assert_eq!(graft_main, peer_main, "byte-identical SHA alignment");

    // Repeated explicit sync ticks must never roll main back.
    for _ in 0..3 {
        let (code, st) = post_peer_sync(addr, &tokens.writer, owner, repo);
        assert_eq!(code, 200, "sync tick: {st}");
        assert_eq!(state_kind(&st), "synced", "status: {st}");
        assert_eq!(
            bare_ok(&graft, &["rev-parse", "refs/heads/main"]),
            graft_main
        );
        assert_eq!(bare_ok(&peer, &["rev-parse", "refs/heads/main"]), peer_main);
    }

    // CLI status + sync both work against the real daemon.
    let status_out = graft_cli(
        &["peer", "status", &format!("{owner}/{repo}")],
        addr,
        &tokens.writer,
    );
    assert!(
        status_out.status.success(),
        "graft peer status rc: {}",
        String::from_utf8_lossy(&status_out.stderr)
    );
    let status_text = String::from_utf8_lossy(&status_out.stdout);
    assert!(
        status_text.contains("synced"),
        "table status: {status_text}"
    );
    assert!(status_text.contains("STATE"));

    let json_out = graft_cli(
        &[
            "peer",
            "status",
            &format!("{owner}/{repo}"),
            "--format",
            "json",
        ],
        addr,
        &tokens.writer,
    );
    assert!(json_out.status.success());
    let json_text = String::from_utf8_lossy(&json_out.stdout);
    assert!(
        json_text.contains("\"kind\":\"synced\"") || json_text.contains("\"kind\": \"synced\""),
        "{json_text}"
    );

    let sync_out = graft_cli(
        &["peer", "sync", "--repo", &format!("{owner}/{repo}")],
        addr,
        &tokens.writer,
    );
    assert!(
        sync_out.status.success(),
        "graft peer sync rc: {}",
        String::from_utf8_lossy(&sync_out.stderr)
    );
    assert!(String::from_utf8_lossy(&sync_out.stdout).contains("synced"));

    // shadow_write_through land is rejected with 400.
    let swt = scratch.path().join("swt.git");
    init_bare(&swt);
    let (code, _) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({
            "owner": "peerorg", "name": "swt", "default_branch": "main",
            "mode": "shadow_write_through", "upstream_url": swt.to_str().unwrap()
        })),
    );
    assert_eq!(code, 201);
    let (land_code_swt, body) = land_change(addr, &tokens.maintainer, "peerorg", "swt", 1);
    assert_eq!(land_code_swt, 400, "SWT land must be 400: {body}");
    let msg = body.get("error").and_then(Value::as_str).unwrap_or("");
    assert!(
        msg.contains("shadow_write_through") && msg.contains("PeerReconcile"),
        "msg: {msg}"
    );
}

// ---------------------------------------------------------------------------
// Test 2: peer-ahead fast-forward
// ---------------------------------------------------------------------------

#[test]
fn test_peer_reconcile_peer_ahead_fast_forward() {
    let scratch = ScratchDir::new("t2");
    let tokens = Tokens::new("t2");
    let (addr, _guard, data) = spawn_daemon(&scratch, &tokens, "0");

    let owner = "peerorg";
    let repo = "peerahead";
    let peer = scratch.path().join("peer.git");
    init_bare(&peer);
    create_primary(addr, &tokens.admin, owner, repo, Some(&peer));
    let graft = graft_bare(&data, owner, repo);
    let url = auth_url(addr, owner, repo, &tokens.writer);

    let seed = init_work(&scratch.path().join("seed"));
    let base_oid = seed_commit(&seed, "README.md", "base\n", "base");
    assert!(
        git_cmd(&seed, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&seed, &["push", peer.to_str().unwrap(), "main"])
            .status
            .success()
    );
    assert_eq!(bare_ok(&graft, &["rev-parse", "main"]), base_oid);

    // Advance the peer directly with a new commit.
    let peer_work = scratch.path().join("peer-work");
    let clone = Command::new("git")
        .args(["clone", peer.to_str().unwrap(), peer_work.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        clone.status.success(),
        "clone peer: {}",
        String::from_utf8_lossy(&clone.stderr)
    );
    git_ok(&peer_work, &["config", "user.name", "peer-e2e"]);
    git_ok(&peer_work, &["config", "user.email", "peer@localhost"]);
    fs::write(peer_work.join("peer-only.txt"), "peer B\n").unwrap();
    git_ok(&peer_work, &["add", "."]);
    git_ok(&peer_work, &["commit", "-m", "peer advance"]);
    let peer_oid = git_ok(&peer_work, &["rev-parse", "HEAD"]);
    git_ok(&peer_work, &["push", "origin", "main"]);
    assert_eq!(bare_ok(&peer, &["rev-parse", "main"]), peer_oid);

    let (code, st) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code, 200, "sync: {st}");
    assert_eq!(relation_kind(&st), "peer_ahead", "relation: {st}");
    assert_eq!(state_kind(&st), "synced", "state: {st}");
    assert_eq!(
        st.get("peer_oid").and_then(Value::as_str),
        Some(peer_oid.as_str())
    );

    // Graft CAS fast-forwarded exactly to the peer OID.
    assert_eq!(bare_ok(&graft, &["rev-parse", "refs/heads/main"]), peer_oid);
    assert_eq!(bare_ok(&peer, &["rev-parse", "refs/heads/main"]), peer_oid);
}

// ---------------------------------------------------------------------------
// Test 3: outage durable pending_push + recovery
// ---------------------------------------------------------------------------

#[test]
fn test_peer_reconcile_outage_durable_retry_and_recovery() {
    let scratch = ScratchDir::new("t3");
    let tokens = Tokens::new("t3");
    let (addr, _guard, data) = spawn_daemon(&scratch, &tokens, "0");

    let owner = "peerorg";
    let repo = "outage";
    // Peer path intentionally does not exist yet.
    let peer = scratch.path().join("peer.git");
    create_primary(addr, &tokens.admin, owner, repo, Some(&peer));
    let graft = graft_bare(&data, owner, repo);
    let url = auth_url(addr, owner, repo, &tokens.writer);

    let seed = init_work(&scratch.path().join("seed"));
    seed_commit(&seed, "README.md", "base\n", "base");
    let push = git_cmd(&seed, &["push", url.as_str(), "main"]);
    assert!(
        push.status.success(),
        "bootstrap: {}",
        String::from_utf8_lossy(&push.stderr)
    );

    // A real land while the peer is absent must return 200 with no outage coupling.
    fs::write(seed.join("feature.txt"), "local work\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "local feature"]);
    let head = git_ok(&seed, &["rev-parse", "HEAD"]);
    let push_out = git_cmd(&seed, &["push", url.as_str(), "HEAD:refs/for/main"]);
    let push_err = String::from_utf8_lossy(&push_out.stderr).into_owned();
    assert!(
        push_out.status.success(),
        "refs/for push failed rc={:?}: {push_err}\n{}",
        push_out.status.code(),
        String::from_utf8_lossy(&push_out.stdout)
    );
    assert!(!push_err.contains("REJECT"), "{push_err}");
    let n = find_change_by_head(addr, &tokens.writer, owner, repo, &head);
    let t0 = Instant::now();
    let (land_code, land) = land_change(addr, &tokens.maintainer, owner, repo, n);
    let land_elapsed = t0.elapsed();
    assert_eq!(
        land_code, 200,
        "land must stay decoupled from peer outage: {land}"
    );
    assert!(
        land_elapsed < Duration::from_secs(15),
        "land blocked on peer: {land_elapsed:?}"
    );

    // Durable pending_push recorded immediately.
    let st = get_peer(addr, &tokens.writer, owner, repo);
    assert_eq!(state_kind(&st), "pending_push", "status after land: {st}");

    // A failed explicit sync keeps pending and increments failures (durable retry).
    let (fail_code, failed) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(
        fail_code, 200,
        "failed probe still returns status: {failed}"
    );
    assert_eq!(
        state_kind(&failed),
        "pending_push",
        "failed sync status: {failed}"
    );
    assert!(
        failed
            .get("consecutive_failures")
            .and_then(Value::as_u64)
            .unwrap_or(0)
            >= 1
    );

    // Restore the peer bare repo and converge.
    init_bare(&peer);
    let (code, recovered) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code, 200, "recovery sync: {recovered}");
    assert_eq!(
        state_kind(&recovered),
        "synced",
        "recovery state: {recovered}"
    );
    let graft_main = bare_ok(&graft, &["rev-parse", "refs/heads/main"]);
    let peer_main = bare_ok(&peer, &["rev-parse", "refs/heads/main"]);
    assert_eq!(graft_main, peer_main, "converged SHA");
    assert!(
        recovered
            .get("last_synced_oid")
            .and_then(Value::as_str)
            .is_some_and(|s| s == graft_main)
    );
}

// ---------------------------------------------------------------------------
// Test 4: divergence archive + idempotent change + 2-parent merge + converge
// ---------------------------------------------------------------------------

#[test]
fn test_peer_reconcile_diverged_archive_merge_and_converge() {
    let scratch = ScratchDir::new("t4");
    let tokens = Tokens::new("t4");
    let (addr, _guard, data) = spawn_daemon(&scratch, &tokens, "0");

    let owner = "peerorg";
    let repo = "diverge";
    let peer = scratch.path().join("peer.git");
    init_bare(&peer);
    create_primary(addr, &tokens.admin, owner, repo, Some(&peer));
    let graft = graft_bare(&data, owner, repo);
    let url = auth_url(addr, owner, repo, &tokens.writer);

    // Common base.
    let base_work = init_work(&scratch.path().join("base"));
    let base_oid = seed_commit(&base_work, "README.md", "base\n", "base");
    assert!(
        git_cmd(&base_work, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&base_work, &["push", peer.to_str().unwrap(), "main"])
            .status
            .success()
    );

    // Graft advances independently with file A (direct Primary push), based on
    // the shared base already present in the graft bare repo.
    let graft_work = scratch.path().join("graft-work");
    let clone_g = Command::new("git")
        .args([
            "clone",
            graft.to_str().unwrap(),
            graft_work.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        clone_g.status.success(),
        "clone graft: {}",
        String::from_utf8_lossy(&clone_g.stderr)
    );
    git_ok(&graft_work, &["config", "user.name", "peer-e2e"]);
    git_ok(&graft_work, &["config", "user.email", "peer@localhost"]);
    fs::write(graft_work.join("a.txt"), "A-content\n").unwrap();
    git_ok(&graft_work, &["add", "."]);
    git_ok(&graft_work, &["commit", "-m", "graft A"]);
    let local_oid = git_ok(&graft_work, &["rev-parse", "HEAD"]);
    let push_a = git_cmd(&graft_work, &["push", url.as_str(), "main"]);
    assert!(
        push_a.status.success(),
        "graft A push: {}",
        String::from_utf8_lossy(&push_a.stderr)
    );

    // Peer advances independently with file B.
    let peer_work = scratch.path().join("peer-work");
    let clone = Command::new("git")
        .args(["clone", peer.to_str().unwrap(), peer_work.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clone.status.success());
    git_ok(&peer_work, &["config", "user.name", "peer-e2e"]);
    git_ok(&peer_work, &["config", "user.email", "peer@localhost"]);
    fs::write(peer_work.join("b.txt"), "B-content\n").unwrap();
    git_ok(&peer_work, &["add", "."]);
    git_ok(&peer_work, &["commit", "-m", "peer B"]);
    let peer_oid = git_ok(&peer_work, &["rev-parse", "HEAD"]);
    git_ok(&peer_work, &["push", "origin", "main"]);

    assert_ne!(local_oid, peer_oid);
    assert_eq!(bare_ok(&graft, &["rev-parse", "main"]), local_oid);
    assert_eq!(bare_ok(&peer, &["rev-parse", "main"]), peer_oid);

    // First divergence sync.
    let (code, st) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code, 200, "diverge sync: {st}");
    assert_eq!(relation_kind(&st), "diverged", "relation: {st}");
    assert_eq!(state_kind(&st), "diverged", "state: {st}");
    let merge_base = st
        .get("relation")
        .and_then(|r| r.get("merge_base"))
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!merge_base.is_empty(), "merge base should be present: {st}");

    // Neither side overwritten.
    assert_eq!(
        bare_ok(&graft, &["rev-parse", "refs/heads/main"]),
        local_oid
    );
    assert_eq!(bare_ok(&peer, &["rev-parse", "refs/heads/main"]), peer_oid);

    // Peer OID archived under the dedicated namespace.
    let archive_ref = st
        .get("diverged_archive_ref")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    assert!(
        archive_ref.starts_with("refs/graft/peer-diverged/main/"),
        "archive ref: {archive_ref}"
    );
    assert_eq!(
        bare_ok(&graft, &["rev-parse", archive_ref.as_str()]),
        peer_oid
    );

    // Auto-created open peer-diverged change.
    let n = st
        .get("diverged_change_number")
        .and_then(Value::as_i64)
        .expect("change number");
    assert!(n > 0);
    let (ccode, change) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/changes/{n}"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(ccode, 200);
    let change = change.get("change").cloned().unwrap_or(change);
    let cid = change
        .get("change_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(cid.starts_with("peer-diverged-"), "change id: {cid}");
    assert_eq!(
        change.get("head_oid").and_then(Value::as_str),
        Some(peer_oid.as_str())
    );
    assert_eq!(change.get("state").and_then(Value::as_str), Some("open"));

    // Idempotent re-sync: same archive + change number, no duplicate.
    let (code2, st2) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code2, 200);
    assert_eq!(state_kind(&st2), "diverged");
    assert_eq!(
        st2.get("diverged_change_number").and_then(Value::as_i64),
        Some(n),
        "must not duplicate the change"
    );
    assert_eq!(
        st2.get("diverged_archive_ref").and_then(Value::as_str),
        Some(archive_ref.as_str())
    );
    let (_, list) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/changes?state=open"),
        Some(&tokens.writer),
        None,
    );
    let peer_changes: Vec<&Value> = list
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c.get("change_id")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("peer-diverged-"))
        })
        .collect();
    assert_eq!(
        peer_changes.len(),
        1,
        "exactly one peer-diverged change: {list}"
    );

    // Peer advances again while still diverged -> supersedes old change #n so
    // only one open peer-diverged change exists (no orphan leak).
    fs::write(peer_work.join("b2.txt"), "B2-content\n").unwrap();
    git_ok(&peer_work, &["add", "."]);
    git_ok(&peer_work, &["commit", "-m", "peer B2"]);
    let peer_oid = git_ok(&peer_work, &["rev-parse", "HEAD"]);
    git_ok(&peer_work, &["push", "origin", "main"]);
    let (code3, st3) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code3, 200, "second diverge sync: {st3}");
    assert_eq!(state_kind(&st3), "diverged");
    let n2 = st3
        .get("diverged_change_number")
        .and_then(Value::as_i64)
        .expect("superseded change number");
    assert_ne!(n2, n, "new peer tip should create a new change");
    let (old_code, old_ch) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/changes/{n}"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(old_code, 200);
    let old_ch = old_ch.get("change").cloned().unwrap_or(old_ch);
    assert_eq!(
        old_ch.get("state").and_then(Value::as_str),
        Some("closed"),
        "superseded peer-diverged change #{n} must auto-close: {old_ch}"
    );
    let (_, list_after) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/changes?state=open"),
        Some(&tokens.writer),
        None,
    );
    let open_pdiv: Vec<&Value> = list_after
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c.get("change_id")
                .and_then(Value::as_str)
                .is_some_and(|s| s.starts_with("peer-diverged-"))
        })
        .collect();
    assert_eq!(
        open_pdiv.len(),
        1,
        "only the latest peer-diverged change should stay open: {list_after}"
    );

    // Land the latest diverged change -> genuine 2-parent merge containing A, B and B2.
    let (lcode, landed) = land_change(addr, &tokens.maintainer, owner, repo, n2);
    assert_eq!(lcode, 200, "merge land: {landed}");
    let merge_oid = landed
        .get("merged_commit_oid")
        .and_then(Value::as_str)
        .unwrap_or("");
    assert!(!merge_oid.is_empty(), "landed change: {landed}");

    let parents_line = bare_ok(
        &graft,
        &["rev-list", "--parents", "-n", "1", "refs/heads/main"],
    );
    let parts: Vec<&str> = parents_line.split_whitespace().collect();
    assert_eq!(
        parts.len(),
        3,
        "merge commit must have 2 parents: {parents_line}"
    );
    assert_eq!(parts[0], merge_oid);
    assert_eq!(parts[1], local_oid, "first parent is graft tip");
    assert_eq!(parts[2], peer_oid, "second parent is peer tip");

    let a_content = bare_text(&graft, &["show", "refs/heads/main:a.txt"]);
    let b_content = bare_text(&graft, &["show", "refs/heads/main:b.txt"]);
    assert!(
        a_content.contains("A-content"),
        "merge contains A: {a_content}"
    );
    assert!(
        b_content.contains("B-content"),
        "merge contains B: {b_content}"
    );

    // Next sync fast-forwards the peer to the merge (zero force, zero loss).
    let (sc, synced) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(sc, 200, "final sync: {synced}");
    assert_eq!(state_kind(&synced), "synced", "final state: {synced}");
    let graft_main = bare_ok(&graft, &["rev-parse", "refs/heads/main"]);
    let peer_main = bare_ok(&peer, &["rev-parse", "refs/heads/main"]);
    assert_eq!(graft_main, merge_oid);
    assert_eq!(peer_main, merge_oid, "peer fast-forwarded to merge");
    let peer_a = bare_text(&peer, &["show", "main:a.txt"]);
    let peer_b = bare_text(&peer, &["show", "main:b.txt"]);
    assert!(peer_a.contains("A-content") && peer_b.contains("B-content"));

    // A further sync is a clean no-op (equal) and never rewrites history.
    let (nc, noop) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(nc, 200);
    assert_eq!(relation_kind(&noop), "equal");
    assert_eq!(bare_ok(&peer, &["rev-parse", "main"]), merge_oid);
    let _ = base_oid;
}

// ---------------------------------------------------------------------------
// Test 5: protected default branch staging (`refs/heads/graft-sync/<branch>`)
//         -> external verification -> lossless FF -> automatic staging cleanup
// ---------------------------------------------------------------------------

#[test]
fn test_peer_reconcile_protected_branch_stages_verifies_and_cleans_up() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = ScratchDir::new("t5-prot");
    let tokens = Tokens::new("t5");
    let (addr, _guard, data) = spawn_daemon(&scratch, &tokens, "0");

    let owner = "peerorg";
    let repo = "protected";
    let peer = scratch.path().join("peer.git");
    init_bare(&peer);

    // Seed common base on both peer and Graft before installing branch protection.
    create_primary(addr, &tokens.admin, owner, repo, Some(&peer));
    let graft = graft_bare(&data, owner, repo);
    let url = auth_url(addr, owner, repo, &tokens.writer);

    let work = init_work(&scratch.path().join("work"));
    let base_oid = seed_commit(&work, "README.md", "base\n", "base");
    assert!(
        git_cmd(&work, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&work, &["push", peer.to_str().unwrap(), "main"])
            .status
            .success()
    );

    // Simulate GitHub's GH006 protected branch check on peer.git: pushes to
    // refs/heads/main are rejected until `verified/<new_oid>` exists, while
    // non-protected staging refs (`refs/heads/graft-sync/*`) are accepted.
    let verified_dir = peer.join("verified");
    fs::create_dir_all(&verified_dir).unwrap();
    let hook_path = peer.join("hooks").join("pre-receive");
    fs::write(
        &hook_path,
        format!(
            "#!/bin/sh\n\
             while read old new ref; do\n\
               if [ \"$ref\" = \"refs/heads/main\" ]; then\n\
                 if [ ! -f \"{}/$new\" ]; then\n\
                   echo 'remote: error: GH006: Protected branch update failed for refs/heads/main.' >&2\n\
                   echo 'remote: - Required status check \"n252/verify\" is expected.' >&2\n\
                   exit 1\n\
                 fi\n\
               fi\n\
             done\n\
             exit 0\n",
            verified_dir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    // Advance Graft Primary main with commit_1.
    let commit_1 = seed_commit(&work, "feature.txt", "one\n", "feat: commit 1");
    assert!(
        git_cmd(&work, &["push", url.as_str(), "main"])
            .status
            .success()
    );

    // First reconcile: main rejected with GH006 -> Graft stages commit_1 on
    // refs/heads/graft-sync/main without bypassing branch protection.
    let (code, st1) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code, 200, "stage sync: {st1}");
    assert_eq!(state_kind(&st1), "pending_push", "state: {st1}");
    assert_eq!(
        st1.get("staged_oid").and_then(Value::as_str),
        Some(commit_1.as_str()),
        "staged_oid must track staged commit: {st1}"
    );
    assert_eq!(
        st1.get("consecutive_failures").and_then(Value::as_u64),
        Some(0),
        "freshly staged commit within verification window must not false-alarm: {st1}"
    );
    assert_eq!(
        bare_ok(&peer, &["rev-parse", "refs/heads/main"]),
        base_oid,
        "peer main must remain protected before verification"
    );
    assert_eq!(
        bare_ok(&peer, &["rev-parse", "refs/heads/graft-sync/main"]),
        commit_1,
        "peer staging ref must hold exact commit_1 SHA"
    );

    // Simulate external verifier (`n252/verify`) verifying graft-sync/main and
    // posting success status for commit_1.
    fs::write(verified_dir.join(&commit_1), b"pass\n").unwrap();

    // Next reconcile: main push now succeeds under branch protection, SHAs match
    // byte-for-byte, and refs/heads/graft-sync/main is cleanly deleted.
    let (code2, st2) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code2, 200, "converge sync: {st2}");
    assert_eq!(state_kind(&st2), "synced", "converged state: {st2}");
    assert!(
        st2.get("staged_oid").is_none()
            || st2.get("staged_oid").and_then(Value::as_str) == Some(""),
        "staged_oid must clear after convergence: {st2}"
    );
    assert_eq!(bare_ok(&graft, &["rev-parse", "refs/heads/main"]), commit_1);
    assert_eq!(bare_ok(&peer, &["rev-parse", "refs/heads/main"]), commit_1);
    let staging_exists = Command::new("git")
        .args([
            "--git-dir",
            peer.to_str().unwrap(),
            "rev-parse",
            "--verify",
            "-q",
            "refs/heads/graft-sync/main",
        ])
        .output()
        .unwrap()
        .status
        .success();
    assert!(
        !staging_exists,
        "refs/heads/graft-sync/main must be deleted after main converges"
    );

    // Pre-create a stale unrelated staging ref on peer, land commit_2 on Graft,
    // and verify Graft replaces refs/heads/graft-sync/main via delete+recreate
    // (zero `--force`), then converges once commit_2 is verified.
    let stale_work = init_work(&scratch.path().join("stale-work"));
    let stale_oid = seed_commit(&stale_work, "unrelated.txt", "stale\n", "stale commit");
    assert!(
        git_cmd(
            &stale_work,
            &[
                "push",
                peer.to_str().unwrap(),
                "HEAD:refs/heads/graft-sync/main"
            ]
        )
        .status
        .success()
    );
    assert_eq!(
        bare_ok(&peer, &["rev-parse", "refs/heads/graft-sync/main"]),
        stale_oid
    );

    let commit_2 = seed_commit(&work, "feature.txt", "two\n", "feat: commit 2");
    assert!(
        git_cmd(&work, &["push", url.as_str(), "main"])
            .status
            .success()
    );

    let (code3, st3) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code3, 200, "re-stage sync: {st3}");
    assert_eq!(state_kind(&st3), "pending_push");
    assert_eq!(
        bare_ok(&peer, &["rev-parse", "refs/heads/graft-sync/main"]),
        commit_2,
        "stale non-ancestor staging ref must be replaced cleanly"
    );

    fs::write(verified_dir.join(&commit_2), b"pass\n").unwrap();
    let (code4, st4) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code4, 200, "converge 2: {st4}");
    assert_eq!(state_kind(&st4), "synced");
    assert_eq!(bare_ok(&peer, &["rev-parse", "refs/heads/main"]), commit_2);
}

#[test]
fn test_peer_reconcile_diverged_cleans_staging_ref_and_exports_staged_peers() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = ScratchDir::new("t6-div-clean");
    let tokens = Tokens::new("t6");
    let (addr, _guard, _data) = spawn_daemon(&scratch, &tokens, "0");

    let owner = "peerorg";
    let repo = "stageclean";
    let peer = scratch.path().join("peer.git");
    init_bare(&peer);

    create_primary(addr, &tokens.admin, owner, repo, Some(&peer));
    let url = auth_url(addr, owner, repo, &tokens.writer);

    let work = init_work(&scratch.path().join("work"));
    let _base_oid = seed_commit(&work, "README.md", "base\n", "base");
    assert!(
        git_cmd(&work, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&work, &["push", peer.to_str().unwrap(), "main"])
            .status
            .success()
    );

    let allow_file = peer.join("allow-main");
    let hook_path = peer.join("hooks").join("pre-receive");
    fs::write(
        &hook_path,
        format!(
            "#!/bin/sh\n\
             while read old new ref; do\n\
               if [ \"$ref\" = \"refs/heads/main\" ] && [ ! -f \"{}\" ]; then\n\
                 echo 'remote: error: GH006: Protected branch update failed for refs/heads/main.' >&2\n\
                 exit 1\n\
               fi\n\
             done\n\
             exit 0\n",
            allow_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

    let commit_local = seed_commit(&work, "local.txt", "local\n", "local commit");
    assert!(
        git_cmd(&work, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    let (code, st1) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code, 200, "stage sync: {st1}");
    assert_eq!(st1["staged_oid"].as_str(), Some(commit_local.as_str()));

    let (mc, metrics) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(mc, 200);
    let staged = metrics["staged_peers"]
        .as_array()
        .expect("staged_peers array");
    assert_eq!(staged.len(), 1, "expected 1 staged peer: {metrics}");
    assert_eq!(staged[0]["repo"].as_str(), Some("peerorg/stageclean"));
    assert_eq!(
        staged[0]["staged_oid"].as_str(),
        Some(commit_local.as_str())
    );

    fs::write(&allow_file, b"ok").unwrap();
    let peer_work = init_work(&scratch.path().join("peerwork"));
    assert!(
        git_cmd(&peer_work, &["fetch", peer.to_str().unwrap(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&peer_work, &["checkout", "-B", "main", "FETCH_HEAD"])
            .status
            .success()
    );
    let _peer_commit = seed_commit(&peer_work, "peer.txt", "peer\n", "peer commit");
    assert!(
        git_cmd(&peer_work, &["push", peer.to_str().unwrap(), "main"])
            .status
            .success()
    );

    let (code2, st2) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(code2, 200, "diverged sync: {st2}");
    assert_eq!(state_kind(&st2), "diverged", "expected diverged: {st2}");
    assert!(
        st2.get("staged_oid")
            .and_then(Value::as_str)
            .unwrap_or("")
            .is_empty(),
        "diverged must clear staged_oid: {st2}"
    );
    let stage_ref = git_cmd(
        &peer,
        &["show-ref", "--verify", "refs/heads/graft-sync/main"],
    );
    assert!(
        !stage_ref.status.success(),
        "diverged must delete refs/heads/graft-sync/main on peer"
    );
}

fn post_peer_heal(addr: SocketAddr, token: &str, owner: &str, repo: &str) -> (u16, Value) {
    api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/peer/heal"),
        Some(token),
        None,
    )
}

fn clone_and_commit(src: &Path, dst: &Path, file: &str, content: &str, msg: &str) -> String {
    let clone = Command::new("git")
        .args(["clone", src.to_str().unwrap(), dst.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        clone.status.success(),
        "clone {}: {}",
        src.display(),
        String::from_utf8_lossy(&clone.stderr)
    );
    git_ok(dst, &["config", "user.name", "peer-e2e"]);
    git_ok(dst, &["config", "user.email", "peer@localhost"]);
    seed_commit(dst, file, content, msg)
}

#[test]
fn test_peer_heal_clean_divergence_lossless_merge_and_conflict_fail_closed() {
    let scratch = ScratchDir::new("t7-heal");
    let tokens = Tokens::new("t7");
    let (addr, _guard, data) = spawn_daemon(&scratch, &tokens, "0");

    let owner = "peerorg";
    let repo = "healtest";
    let peer = scratch.path().join("peer.git");
    init_bare(&peer);
    create_primary(addr, &tokens.admin, owner, repo, Some(&peer));
    let graft = graft_bare(&data, owner, repo);
    let url = auth_url(addr, owner, repo, &tokens.writer);

    // Shadow repo for non-Primary 400 guard.
    let (scode, _) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({
            "owner": owner, "name": "healshadow", "default_branch": "main",
            "mode": "shadow_read_only", "upstream_url": peer.to_str().unwrap()
        })),
    );
    assert_eq!(scode, 201);

    let base_work = init_work(&scratch.path().join("base"));
    fs::write(base_work.join("README.md"), "base\n").unwrap();
    fs::write(base_work.join("shared.txt"), "line1\n").unwrap();
    git_ok(&base_work, &["add", "."]);
    git_ok(&base_work, &["commit", "-m", "base"]);
    assert!(
        git_cmd(&base_work, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&base_work, &["push", peer.to_str().unwrap(), "main"])
            .status
            .success()
    );

    // RBAC and fail-closed guards before divergence.
    let (writer_code, _) = post_peer_heal(addr, &tokens.writer, owner, repo);
    assert_eq!(writer_code, 403, "writer must not invoke peer/heal");
    let (not_div_code, _) = post_peer_heal(addr, &tokens.maintainer, owner, repo);
    assert_eq!(not_div_code, 409, "non-diverged repo must reject 409");
    let (shadow_code, _) = post_peer_heal(addr, &tokens.maintainer, owner, "healshadow");
    assert_eq!(shadow_code, 400, "shadow repo must reject 400");

    // Clean disjoint divergence.
    let graft_work = scratch.path().join("graft-w1");
    let local_a = clone_and_commit(&graft, &graft_work, "local-only.txt", "L\n", "local A");
    assert!(
        git_cmd(&graft_work, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    let peer_work = scratch.path().join("peer-w1");
    let peer_b = clone_and_commit(&peer, &peer_work, "peer-only.txt", "P\n", "peer B");
    git_ok(&peer_work, &["push", "origin", "main"]);

    let (sync_code, sync_st) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(sync_code, 200, "sync diverge: {sync_st}");
    assert_eq!(state_kind(&sync_st), "diverged");
    let div_num = sync_st["diverged_change_number"].as_i64().unwrap();

    let (heal_code, heal) = post_peer_heal(addr, &tokens.maintainer, owner, repo);
    assert_eq!(heal_code, 200, "clean heal must succeed: {heal}");
    assert_eq!(heal["outcome"]["kind"].as_str(), Some("healed_synced"));
    assert_eq!(heal["change_number"].as_i64(), Some(div_num));
    assert_eq!(state_kind(&heal["peer_status"]), "synced");
    let merge_oid = heal["merged_commit_oid"].as_str().unwrap();
    assert_eq!(heal["peer_status"]["local_oid"].as_str(), Some(merge_oid));
    assert_eq!(heal["peer_status"]["peer_oid"].as_str(), Some(merge_oid));

    for bare in [&graft, &peer] {
        assert_eq!(bare_ok(bare, &["rev-parse", "refs/heads/main"]), merge_oid);
        let parents = bare_ok(
            bare,
            &["rev-list", "--parents", "-n", "1", "refs/heads/main"],
        );
        let parts: Vec<&str> = parents.split_whitespace().collect();
        assert_eq!(
            parts.len(),
            3,
            "expected 2 parents on {}: {parents}",
            bare.display()
        );
        assert_eq!(parts[1], local_a);
        assert_eq!(parts[2], peer_b);
        let history = bare_text(bare, &["rev-list", "refs/heads/main"]);
        assert!(history.contains(&local_a) && history.contains(&peer_b));
        assert!(bare_text(bare, &["show", "refs/heads/main:local-only.txt"]).contains('L'));
        assert!(bare_text(bare, &["show", "refs/heads/main:peer-only.txt"]).contains('P'));
    }

    // Conflicting divergence fails closed with HTTP 409 and preserves both tips.
    let graft_work2 = scratch.path().join("graft-w2");
    let local_c = clone_and_commit(
        &graft,
        &graft_work2,
        "shared.txt",
        "local-edit\n",
        "local C",
    );
    assert!(
        git_cmd(&graft_work2, &["push", url.as_str(), "main"])
            .status
            .success()
    );
    let peer_work2 = scratch.path().join("peer-w2");
    let peer_c = clone_and_commit(&peer, &peer_work2, "shared.txt", "peer-edit\n", "peer C");
    git_ok(&peer_work2, &["push", "origin", "main"]);

    let (sc2, st2) = post_peer_sync(addr, &tokens.writer, owner, repo);
    assert_eq!(sc2, 200, "sync conflict: {st2}");
    assert_eq!(state_kind(&st2), "diverged");
    let conflict_num = st2["diverged_change_number"].as_i64().unwrap();

    let (hc2, hb2) = post_peer_heal(addr, &tokens.maintainer, owner, repo);
    assert_eq!(hc2, 409, "conflict heal must fail closed 409: {hb2}");
    assert_eq!(
        hb2["outcome"]["kind"].as_str(),
        Some("conflict_manual_required")
    );
    let conflicts: Vec<&str> = hb2["conflict_paths"]
        .as_array()
        .expect("conflict_paths array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        conflicts.contains(&"shared.txt"),
        "conflicts: {conflicts:?}"
    );

    assert_eq!(bare_ok(&graft, &["rev-parse", "refs/heads/main"]), local_c);
    assert_eq!(bare_ok(&peer, &["rev-parse", "refs/heads/main"]), peer_c);
    assert_eq!(
        state_kind(&get_peer(addr, &tokens.writer, owner, repo)),
        "diverged"
    );
    let (cc, ch) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/changes/{conflict_num}"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(cc, 200);
    let ch = ch.get("change").cloned().unwrap_or(ch);
    assert_eq!(ch["state"].as_str(), Some("open"));
}

#[test]
fn test_fleet_and_org_train_aggregator_rbac_and_counts() {
    let scratch = ScratchDir::new("t8-fleet");
    let admin = "fleet-admin-0001";
    let writer = "fleet-writer-0002";
    let reader_all = "fleet-reader-0003";
    let scoped_reader = "fleet-scoped-0004";
    let now = "2026-01-01T00:00:00Z";
    let rec = |id: &str, raw: &str, login: &str, role: &str, repos: Value| {
        json!({
            "id": id,
            "token_sha256": sha256_hex(raw),
            "principal": {"kind": "human", "login": login, "role": role},
            "role": role,
            "repos": repos,
            "status": "active",
            "created_at": now,
        })
    };
    let tokens_file = scratch.path().join("tokens.json");
    fs::write(
        &tokens_file,
        serde_json::to_vec_pretty(&json!([
            rec("tok-admin", admin, "fleet-admin", "admin", json!([])),
            rec("tok-writer", writer, "fleet-writer", "write", json!([])),
            rec(
                "tok-read-all",
                reader_all,
                "fleet-reader",
                "read",
                json!([])
            ),
            rec(
                "tok-read-scoped",
                scoped_reader,
                "fleet-scoped",
                "read",
                json!(["org-a/alpha"])
            ),
        ]))
        .unwrap(),
    )
    .unwrap();
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let log = scratch.path().join("graftd.log");
    let _guard = DaemonGuard::spawn(addr, &data, &tokens_file, "0", &log);

    // org-a/alpha: synced peer, 3 open changes (2 clean, 1 blocked), 1 active lease.
    let peer_a = scratch.path().join("peer-a.git");
    init_bare(&peer_a);
    create_primary(addr, admin, "org-a", "alpha", Some(&peer_a));
    let url_a = auth_url(addr, "org-a", "alpha", writer);
    let wa = init_work(&scratch.path().join("wa"));
    let base_a = seed_commit(&wa, "README.md", "base\n", "base");
    assert!(
        git_cmd(&wa, &["push", peer_a.to_str().unwrap(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&wa, &["push", url_a.as_str(), "main"])
            .status
            .success()
    );
    assert_eq!(
        state_kind(&post_peer_sync(addr, writer, "org-a", "alpha").1),
        "synced"
    );

    git_ok(&wa, &["checkout", "-B", "c1", &base_a]);
    seed_commit(&wa, "clean.txt", "ok\n", "clean 1");
    assert!(
        git_cmd(&wa, &["push", url_a.as_str(), "HEAD:refs/for/main"])
            .status
            .success()
    );

    git_ok(&wa, &["checkout", "-B", "c2", &base_a]);
    seed_commit(&wa, "conflict.txt", "v1\n", "conflict v1");
    assert!(
        git_cmd(&wa, &["push", url_a.as_str(), "HEAD:refs/for/main"])
            .status
            .success()
    );

    git_ok(&wa, &["checkout", "-B", "c3", &base_a]);
    seed_commit(&wa, "conflict.txt", "v2\n", "conflict v2");
    assert!(
        git_cmd(&wa, &["push", url_a.as_str(), "HEAD:refs/for/main"])
            .status
            .success()
    );

    let (lc, lease) = api(
        addr,
        "POST",
        "/api/v1/repos/org-a/alpha/leases",
        Some(writer),
        Some(&json!({"scope_kind": "issue", "scope_value": "42", "ttl_seconds": 3600})),
    );
    assert_eq!(lc, 201, "create lease: {lease}");

    // org-a/beta: synced idle repo (0 open changes, 0 leases).
    let peer_b = scratch.path().join("peer-b.git");
    init_bare(&peer_b);
    create_primary(addr, admin, "org-a", "beta", Some(&peer_b));
    let url_b = auth_url(addr, "org-a", "beta", writer);
    let wb = init_work(&scratch.path().join("wb"));
    let base_b = seed_commit(&wb, "README.md", "beta\n", "base");
    assert!(
        git_cmd(&wb, &["push", peer_b.to_str().unwrap(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&wb, &["push", url_b.as_str(), "main"])
            .status
            .success()
    );
    assert_eq!(
        state_kind(&post_peer_sync(addr, writer, "org-a", "beta").1),
        "synced"
    );

    // org-b/gamma: diverged peer with 1 auto-created clean open change.
    let peer_g = scratch.path().join("peer-g.git");
    init_bare(&peer_g);
    create_primary(addr, admin, "org-b", "gamma", Some(&peer_g));
    let graft_g = graft_bare(&data, "org-b", "gamma");
    let url_g = auth_url(addr, "org-b", "gamma", writer);
    let wg = init_work(&scratch.path().join("wg"));
    seed_commit(&wg, "README.md", "gamma\n", "base");
    assert!(
        git_cmd(&wg, &["push", url_g.as_str(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&wg, &["push", peer_g.to_str().unwrap(), "main"])
            .status
            .success()
    );
    let wg_loc = scratch.path().join("wg-loc");
    clone_and_commit(&graft_g, &wg_loc, "g-local.txt", "L\n", "local gamma");
    assert!(
        git_cmd(&wg_loc, &["push", url_g.as_str(), "main"])
            .status
            .success()
    );
    let wg_peer = scratch.path().join("wg-peer");
    clone_and_commit(&peer_g, &wg_peer, "g-peer.txt", "P\n", "peer gamma");
    git_ok(&wg_peer, &["push", "origin", "main"]);
    assert_eq!(
        state_kind(&post_peer_sync(addr, writer, "org-b", "gamma").1),
        "diverged"
    );

    // org-b/delta: missing upstream with no local commits -> failed (cf=1).
    let missing_peer = scratch.path().join("does-not-exist.git");
    create_primary(addr, admin, "org-b", "delta", Some(&missing_peer));
    let (dc, dst) = post_peer_sync(addr, writer, "org-b", "delta");
    assert_eq!(dc, 200);
    assert_eq!(state_kind(&dst), "failed");

    // Unauthenticated callers rejected with 401.
    assert_eq!(api(addr, "GET", "/api/v1/fleet/train", None, None).0, 401);
    assert_eq!(
        api(addr, "GET", "/api/v1/orgs/org-a/train", None, None).0,
        401
    );

    // Unscoped reader sees all 4 repos sorted with exact totals.
    let (fc, fleet) = api(addr, "GET", "/api/v1/fleet/train", Some(reader_all), None);
    assert_eq!(fc, 200, "fleet train: {fleet}");
    assert!(fleet.get("org").is_none());
    assert_eq!(fleet["total_repos"].as_u64(), Some(4));
    assert_eq!(fleet["repos_with_open_changes"].as_u64(), Some(2));
    assert_eq!(fleet["total_open_changes"].as_u64(), Some(4));
    assert_eq!(fleet["total_clean"].as_u64(), Some(3));
    assert_eq!(fleet["total_blocked"].as_u64(), Some(1));
    assert_eq!(fleet["diverged_peers"].as_u64(), Some(1));
    assert_eq!(fleet["unhealthy_peers"].as_u64(), Some(2));
    let names: Vec<&str> = fleet["repos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["repo"].as_str())
        .collect();
    assert_eq!(
        names,
        vec!["org-a/alpha", "org-a/beta", "org-b/delta", "org-b/gamma"]
    );
    let alpha = &fleet["repos"][0];
    assert_eq!(alpha["base_oid"].as_str(), Some(base_a.as_str()));
    assert_eq!(alpha["open_changes"].as_u64(), Some(3));
    assert_eq!(alpha["clean_count"].as_u64(), Some(2));
    assert_eq!(alpha["blocked_count"].as_u64(), Some(1));
    assert_eq!(alpha["active_leases"].as_u64(), Some(1));
    assert_eq!(alpha["peer_state"].as_str(), Some("synced"));
    let beta = &fleet["repos"][1];
    assert_eq!(beta["base_oid"].as_str(), Some(base_b.as_str()));
    assert_eq!(beta["open_changes"].as_u64(), Some(0));
    let delta = &fleet["repos"][2];
    assert_eq!(delta["peer_state"].as_str(), Some("failed"));
    assert_eq!(delta["peer_consecutive_failures"].as_u64(), Some(1));

    // Org filters match exact subsets.
    let (oc_a, org_a) = api(
        addr,
        "GET",
        "/api/v1/orgs/org-a/train",
        Some(reader_all),
        None,
    );
    assert_eq!(oc_a, 200);
    assert_eq!(org_a["org"].as_str(), Some("org-a"));
    assert_eq!(org_a["total_repos"].as_u64(), Some(2));
    assert_eq!(org_a["total_open_changes"].as_u64(), Some(3));
    assert_eq!(org_a["total_clean"].as_u64(), Some(2));
    assert_eq!(org_a["total_blocked"].as_u64(), Some(1));
    assert_eq!(org_a["diverged_peers"].as_u64(), Some(0));
    assert_eq!(org_a["unhealthy_peers"].as_u64(), Some(0));

    let (oc_b, org_b) = api(
        addr,
        "GET",
        "/api/v1/orgs/org-b/train",
        Some(reader_all),
        None,
    );
    assert_eq!(oc_b, 200);
    assert_eq!(org_b["org"].as_str(), Some("org-b"));
    assert_eq!(org_b["total_repos"].as_u64(), Some(2));
    assert_eq!(org_b["total_open_changes"].as_u64(), Some(1));
    assert_eq!(org_b["total_clean"].as_u64(), Some(1));
    assert_eq!(org_b["total_blocked"].as_u64(), Some(0));
    assert_eq!(org_b["diverged_peers"].as_u64(), Some(1));
    assert_eq!(org_b["unhealthy_peers"].as_u64(), Some(2));

    // Scoped reader only sees org-a/alpha across fleet and org routes.
    let (sfc, sfleet) = api(
        addr,
        "GET",
        "/api/v1/fleet/train",
        Some(scoped_reader),
        None,
    );
    assert_eq!(sfc, 200);
    assert_eq!(sfleet["total_repos"].as_u64(), Some(1));
    assert_eq!(sfleet["repos"][0]["repo"].as_str(), Some("org-a/alpha"));
    assert_eq!(sfleet["total_open_changes"].as_u64(), Some(3));
    assert_eq!(sfleet["diverged_peers"].as_u64(), Some(0));
    assert_eq!(sfleet["unhealthy_peers"].as_u64(), Some(0));

    let (soc_a, sorg_a) = api(
        addr,
        "GET",
        "/api/v1/orgs/org-a/train",
        Some(scoped_reader),
        None,
    );
    assert_eq!(soc_a, 200);
    assert_eq!(sorg_a["total_repos"].as_u64(), Some(1));
    assert_eq!(sorg_a["repos"][0]["repo"].as_str(), Some("org-a/alpha"));

    let (soc_b, sorg_b) = api(
        addr,
        "GET",
        "/api/v1/orgs/org-b/train",
        Some(scoped_reader),
        None,
    );
    assert_eq!(soc_b, 200);
    assert_eq!(sorg_b["total_repos"].as_u64(), Some(0));
    assert_eq!(sorg_b["repos"].as_array().unwrap().len(), 0);
    assert_eq!(sorg_b["diverged_peers"].as_u64(), Some(0));
    assert_eq!(sorg_b["unhealthy_peers"].as_u64(), Some(0));
}
