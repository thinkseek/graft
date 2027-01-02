//! Real-binary E2E for production observability, RFC3339 logs, clean policy
//! defaults and the safe repo-delete API.
//!
//! Every test drives the REAL compiled `graftd` daemon, the REAL `graft` CLI
//! and REAL `git` against local bare repositories.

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
            "graftd-obs-{prefix}-{}-{}",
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

struct Tokens {
    writer: String,
    maintainer: String,
    admin: String,
}

impl Tokens {
    fn new(tag: &str) -> Self {
        Self {
            writer: format!("obs-{tag}-writer-0002"),
            maintainer: format!("obs-{tag}-maint-0003"),
            admin: format!("obs-{tag}-admin-0004"),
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
            record("tok-writer", &self.writer, "obs-writer", "write"),
            record("tok-maint", &self.maintainer, "obs-maint", "maintainer"),
            record("tok-admin", &self.admin, "obs-admin", "admin"),
        ]);
        let path = dir.join("tokens.json");
        fs::write(&path, serde_json::to_vec_pretty(&tokens).unwrap()).unwrap();
        path
    }
}

fn sha256_hex(raw: &str) -> String {
    let d = Sha256::digest(raw.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

struct Daemon {
    child: Child,
}

impl Daemon {
    fn spawn(addr: SocketAddr, data: &Path, tokens: &Path, log: &Path, extra: &[&str]) -> Self {
        Self::spawn_with_env(addr, data, tokens, log, extra, &[])
    }

    fn spawn_with_env(
        addr: SocketAddr,
        data: &Path,
        tokens: &Path,
        log: &Path,
        extra: &[&str],
        envs: &[(&str, &str)],
    ) -> Self {
        let log_file = fs::File::create(log).expect("create daemon log");
        let mut cmd = Command::new(graftd_bin());
        cmd.args([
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
            "0",
        ])
        .args(extra)
        .env_remove("GRAFT_AUTH_MODE")
        .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
        .envs(envs.iter().copied())
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file));
        let child = cmd.spawn().expect("spawn graftd");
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

impl Drop for Daemon {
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
    git_ok(dir, &["config", "user.name", "obs-e2e"]);
    git_ok(dir, &["config", "user.email", "obs@localhost"]);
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

fn create_repo(addr: SocketAddr, token: &str, body: &Value) -> (u16, Value) {
    api(addr, "POST", "/api/v1/repos", Some(token), Some(body))
}

fn graft_cli(args: &[&str], addr: SocketAddr, token: &str) -> Output {
    let server = format!("http://127.0.0.1:{}", addr.port());
    Command::new(graft_bin())
        .args(args)
        .args(["--server", &server, "--token", token])
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run graft cli")
}

fn seed_commit(work: &Path, file: &str, content: &str, msg: &str) -> String {
    fs::write(work.join(file), content).unwrap();
    git_ok(work, &["add", "."]);
    git_ok(work, &["commit", "-m", msg]);
    git_ok(work, &["rev-parse", "HEAD"])
}

/// Every non-empty log line must carry a `YYYY-MM-DDTHH:MM:SSZ ` prefix.
fn assert_log_timestamped(log: &Path) {
    let text = fs::read_to_string(log).expect("read graftd log");
    assert!(!text.trim().is_empty(), "graftd log should not be empty");
    let mut checked = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let b = line.as_bytes();
        let digit = |i: usize| b[i].is_ascii_digit();
        let ok = b.len() >= 21
            && digit(0)
            && digit(1)
            && digit(2)
            && digit(3)
            && b[4] == b'-'
            && digit(5)
            && digit(6)
            && b[7] == b'-'
            && digit(8)
            && digit(9)
            && b[10] == b'T'
            && digit(11)
            && digit(12)
            && b[13] == b':'
            && digit(14)
            && digit(15)
            && b[16] == b':'
            && digit(17)
            && digit(18)
            && b[19] == b'Z'
            && b[20] == b' ';
        assert!(ok, "log line missing RFC3339 prefix: {line:?}");
        checked += 1;
    }
    assert!(
        checked >= 2,
        "expected banner + token log lines, got {checked}"
    );
    assert!(
        text.lines()
            .any(|l| l.contains("graftd (all-in-one) listening")),
        "startup banner must be logged: {text}"
    );
}

fn repo_snapshot<'a>(metrics: &'a Value, full: &str) -> &'a Value {
    metrics["repos"]
        .as_array()
        .expect("repos array")
        .iter()
        .find(|r| r["repo"].as_str() == Some(full))
        .unwrap_or_else(|| panic!("metrics missing repo {full}: {metrics}"))
}

// ---------------------------------------------------------------------------
// Test 1: counters + CLI + restart persistence + RFC3339 log prefixes
// ---------------------------------------------------------------------------

#[test]
fn test_metrics_counters_persist_across_restart_and_cli() {
    let scratch = ScratchDir::new("persist");
    let tokens = Tokens::new("p1");
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let tokens_file = tokens.write_file(scratch.path());
    let log = scratch.path().join("graftd.log");

    let daemon = Daemon::spawn(addr, &data, &tokens_file, &log, &[]);

    let owner = "obsorg";
    let repo = "metrics";
    let full = format!("{owner}/{repo}");
    let peer = scratch.path().join("peer.git");
    init_bare(&peer);

    let (code, value) = create_repo(
        addr,
        &tokens.admin,
        &json!({
            "owner": owner, "name": repo, "default_branch": "main",
            "mode": "primary", "upstream_url": peer.to_str().unwrap(),
        }),
    );
    assert_eq!(code, 201, "create primary: {value}");
    let graft = graft_bare(&data, owner, repo);
    let url = auth_url(addr, owner, repo, &tokens.writer);

    // Base commit pushed to Graft and the peer.
    let seed = init_work(&scratch.path().join("seed"));
    let base_oid = seed_commit(&seed, "README.md", "base\n", "base");
    let push_base = git_cmd(&seed, &["push", url.as_str(), "main"]);
    assert!(
        push_base.status.success(),
        "bootstrap graft: {}",
        String::from_utf8_lossy(&push_base.stderr)
    );
    let push_peer = git_cmd(&seed, &["push", peer.to_str().unwrap(), "main"]);
    assert!(push_peer.status.success());

    // A real HTTP fetch/clone increments git_fetches.
    let clone_dir = scratch.path().join("clone");
    let clone = Command::new("git")
        .args(["clone", url.as_str(), clone_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        clone.status.success(),
        "clone: {}",
        String::from_utf8_lossy(&clone.stderr)
    );

    // Feature via refs/for/main -> queued change.
    fs::write(seed.join("feature.txt"), "feature\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "feature"]);
    let feature_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let push_err = git_stderr(&seed, &["push", url.as_str(), "HEAD:refs/for/main"]);
    assert!(!push_err.contains("REJECT"), "refs/for push: {push_err}");

    let (code, changes) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/changes"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(code, 200);
    let change_num = changes
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["head_oid"].as_str() == Some(feature_oid.as_str()))
        .and_then(|c| c["number"].as_i64())
        .expect("queued change for feature");

    // Land the change (no required checks on this repo).
    let (land_code, land) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/changes/{change_num}/land"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(land_code, 200, "land: {land}");

    // Explicit peer reconcile pushes the local advance to the bare peer.
    let (sync_code, sync) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/peer/sync"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(sync_code, 200, "peer sync: {sync}");
    assert_eq!(sync["state"]["kind"], "synced");

    // ---- Metrics via HTTP -------------------------------------------------
    let (code, metrics) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(code, 200, "metrics: {metrics}");
    assert!(
        metrics["version"].as_str().is_some_and(|s| !s.is_empty()),
        "version should be non-empty: {metrics}"
    );
    assert_eq!(metrics["role"], "all-in-one");
    assert!(metrics["uptime_secs"].as_u64().is_some());
    assert_eq!(metrics["unhealthy_peers"], json!([]));

    // Metrics is Role::Read: strict mode rejects anonymous callers.
    let (anon_code, anon_body) = api(addr, "GET", "/api/v1/metrics", None, None);
    assert_eq!(anon_code, 401, "anonymous metrics must be 401: {anon_body}");

    let snap = repo_snapshot(&metrics, &full);
    let c = &snap["counters"];
    assert!(c["git_pushes"].as_u64().unwrap() >= 2, "git_pushes: {c}");
    assert!(c["git_fetches"].as_u64().unwrap() >= 1, "git_fetches: {c}");
    assert_eq!(c["changes_queued"].as_u64(), Some(1), "changes_queued: {c}");
    assert_eq!(c["lands_ok"].as_u64(), Some(1), "lands_ok: {c}");
    assert!(c["peer_reconcile_ok"].as_u64().unwrap() >= 1);
    assert!(c["peer_pushes"].as_u64().unwrap() >= 1);
    assert_eq!(snap["open_changes"].as_u64(), Some(0));
    assert_eq!(snap["merged_changes"].as_u64(), Some(1));

    // Totals aggregate at least this repo.
    assert!(metrics["totals"]["lands_ok"].as_u64().unwrap() >= 1);

    // ---- `graft metrics --format json` ------------------------------------
    let cli_json = graft_cli(&["metrics", "--format", "json"], addr, &tokens.writer);
    assert!(
        cli_json.status.success(),
        "graft metrics json rc: {}",
        String::from_utf8_lossy(&cli_json.stderr)
    );
    let cli_metrics: Value = serde_json::from_slice(&cli_json.stdout).expect("cli json");
    let cli_snap = repo_snapshot(&cli_metrics, &full);
    assert_eq!(
        cli_snap["counters"]["lands_ok"].as_u64(),
        c["lands_ok"].as_u64()
    );
    assert_eq!(cli_metrics["unhealthy_peers"], json!([]));

    // Table rendering includes the daemon totals and the repo row.
    let cli_table = graft_cli(&["metrics"], addr, &tokens.writer);
    assert!(cli_table.status.success());
    let table = String::from_utf8_lossy(&cli_table.stdout);
    assert!(table.contains("Graft metrics"), "table header: {table}");
    assert!(table.contains("Totals:"), "totals line: {table}");
    assert!(table.contains(&full), "repo row: {table}");
    assert!(
        table.contains("Unhealthy peers: none"),
        "health line: {table}"
    );

    // Snapshot counters for the restart comparison.
    let counters_before = c.clone();
    let totals_before = metrics["totals"].clone();

    // ---- Restart against the same data dir --------------------------------
    drop(daemon);
    let addr2 = free_addr();
    let log2 = scratch.path().join("graftd-restart.log");
    let daemon2 = Daemon::spawn(addr2, &data, &tokens_file, &log2, &[]);

    let (code, metrics2) = api(addr2, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(code, 200);
    let snap2 = repo_snapshot(&metrics2, &full);
    assert_eq!(snap2["counters"], counters_before, "counters must persist");
    assert_eq!(metrics2["totals"], totals_before, "totals must persist");
    assert_eq!(metrics2["unhealthy_peers"], json!([]));

    // The peer ref is still converged after restart.
    let graft_main = git_ok(&graft, &["rev-parse", "refs/heads/main"]);
    let peer_main = git_ok(&peer, &["rev-parse", "main"]);
    assert_eq!(graft_main, peer_main);
    assert_ne!(graft_main, base_oid);

    drop(daemon2);

    // ---- RFC3339 prefixes on every daemon log line ------------------------
    assert_log_timestamped(&log);
}

// ---------------------------------------------------------------------------
// Test 2: unhealthy peer, stale shadow clear on Primary cutover, repo delete
// ---------------------------------------------------------------------------

#[test]
fn test_metrics_unhealthy_peer_stale_shadow_clear_and_repo_delete() {
    let scratch = ScratchDir::new("obs2");
    let tokens = Tokens::new("p2");
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let tokens_file = tokens.write_file(scratch.path());
    let log = scratch.path().join("graftd.log");
    let _daemon = Daemon::spawn(addr, &data, &tokens_file, &log, &[]);

    // ---- A) stale shadow snapshot cleared on shadow_read_only -> primary --
    let owner = "obsorg";
    let shadow_repo = "cutshadow";
    let upstream = scratch.path().join("cutpeer.git");
    init_bare(&upstream);
    let up_work = init_work(&scratch.path().join("up-seed"));
    seed_commit(&up_work, "README.md", "upstream base\n", "upstream base");
    assert!(
        git_cmd(&up_work, &["push", upstream.to_str().unwrap(), "main"])
            .status
            .success()
    );

    let (code, created) = create_repo(
        addr,
        &tokens.admin,
        &json!({
            "owner": owner, "name": shadow_repo, "default_branch": "main",
            "mode": "shadow_read_only", "upstream_url": upstream.to_str().unwrap(),
        }),
    );
    assert_eq!(code, 201, "create shadow repo: {created}");

    let (sync_code, sync) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{shadow_repo}/shadow/sync"),
        Some(&tokens.writer),
        Some(&json!({"skip_github_api": true, "max_prs": 5})),
    );
    assert_eq!(sync_code, 200, "shadow sync: {sync}");

    let (status_code, status) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{shadow_repo}/shadow/status"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(status_code, 200, "shadow status before cutover: {status}");

    // Cut over to Primary.
    let (patch_code, patched) = api(
        addr,
        "PATCH",
        &format!("/api/v1/repos/{owner}/{shadow_repo}"),
        Some(&tokens.admin),
        Some(&json!({"mode": "primary"})),
    );
    assert_eq!(patch_code, 200, "patch mode: {patched}");
    assert_eq!(patched["mode"], "primary");

    // Stale shadow snapshot must be gone -> 404.
    let (gone_code, gone) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{shadow_repo}/shadow/status"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(
        gone_code, 404,
        "shadow status after cutover must 404: {gone}"
    );

    // ---- B) peer outage surfaces the repo as unhealthy --------------------
    let bad_repo = "unhealthy";
    let missing_peer = scratch.path().join("does-not-exist.git");
    let (code, v) = create_repo(
        addr,
        &tokens.admin,
        &json!({
            "owner": owner, "name": bad_repo, "default_branch": "main",
            "mode": "primary", "upstream_url": missing_peer.to_str().unwrap(),
        }),
    );
    assert_eq!(code, 201, "create unhealthy repo: {v}");

    let bad_url = auth_url(addr, owner, bad_repo, &tokens.writer);
    let bad_seed = init_work(&scratch.path().join("bad-seed"));
    seed_commit(&bad_seed, "README.md", "local\n", "local base");
    assert!(
        git_cmd(&bad_seed, &["push", bad_url.as_str(), "main"])
            .status
            .success()
    );

    // A failed probe still returns the durable status (200) with failures.
    let (sc, st) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{bad_repo}/peer/sync"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(sc, 200, "outage sync returns status: {st}");
    assert!(
        st["consecutive_failures"].as_u64().unwrap_or(0) >= 1,
        "failures recorded: {st}"
    );

    let (mc, metrics) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(mc, 200);
    assert!(
        metrics["unhealthy_peers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|x| x.as_str() == Some(&format!("{owner}/{bad_repo}"))),
        "unhealthy list: {}",
        metrics["unhealthy_peers"]
    );
    let bad_snap = repo_snapshot(&metrics, &format!("{owner}/{bad_repo}"));
    assert!(bad_snap["peer"]["consecutive_failures"].as_u64().unwrap() >= 1);

    // ---- C) DELETE: Admin only, 404 missing, ODB preserved --------------
    let del_repo = "deleteme";
    let (code, v) = create_repo(
        addr,
        &tokens.admin,
        &json!({"owner": owner, "name": del_repo, "mode": "primary"}),
    );
    assert_eq!(code, 201, "create delete target: {v}");
    let odb = graft_bare(&data, owner, del_repo);
    assert!(odb.is_dir(), "bare ODB created: {}", odb.display());
    let state_file = data
        .join("cp-state")
        .join(owner)
        .join(format!("{del_repo}.json"));
    assert!(state_file.is_file(), "cp state file exists");

    // Non-admin (Write) -> 403.
    let (forbidden, _) = api(
        addr,
        "DELETE",
        &format!("/api/v1/repos/{owner}/{del_repo}"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(forbidden, 403, "writer must not delete a repo");

    // State still present after the forbidden attempt.
    assert!(state_file.is_file());

    // Admin delete -> 200 with the deleted coordinate.
    let (deleted_code, deleted) = api(
        addr,
        "DELETE",
        &format!("/api/v1/repos/{owner}/{del_repo}"),
        Some(&tokens.admin),
        None,
    );
    assert_eq!(deleted_code, 200, "delete: {deleted}");
    assert_eq!(deleted["deleted"], json!(format!("{owner}/{del_repo}")));

    // Missing -> 404.
    let (again_code, _) = api(
        addr,
        "DELETE",
        &format!("/api/v1/repos/{owner}/{del_repo}"),
        Some(&tokens.admin),
        None,
    );
    assert_eq!(again_code, 404);
    let (get_code, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{del_repo}"),
        Some(&tokens.admin),
        None,
    );
    assert_eq!(get_code, 404);

    // Only the CP state document is gone; the bare ODB directory survives.
    assert!(!state_file.exists(), "cp-state json must be removed");
    assert!(
        odb.is_dir(),
        "bare ODB must be preserved: {}",
        odb.display()
    );
    assert!(odb.join("HEAD").is_file(), "bare ODB contents preserved");

    // ---- D) `graft repo delete` CLI --------------------------------------
    let cli_repo = "clidelete";
    let (code, v) = create_repo(
        addr,
        &tokens.admin,
        &json!({"owner": owner, "name": cli_repo, "mode": "primary"}),
    );
    assert_eq!(code, 201, "create cli delete target: {v}");
    let cli_del = graft_cli(
        &["repo", "delete", &format!("{owner}/{cli_repo}")],
        addr,
        &tokens.admin,
    );
    assert!(
        cli_del.status.success(),
        "graft repo delete rc: {}\n{}",
        cli_del.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&cli_del.stderr)
    );
    let out = String::from_utf8_lossy(&cli_del.stdout);
    assert!(out.contains("Deleted"), "delete output: {out}");
    let (cli_get, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{cli_repo}"),
        Some(&tokens.admin),
        None,
    );
    assert_eq!(cli_get, 404, "CLI delete must unregister the repo");

    // The log still obeys the RFC3339 prefix contract.
    assert_log_timestamped(&log);
}

#[test]
fn test_observability_accuracy_quarantine_auth_checkrun_412_trailers_and_concurrency() {
    let scratch = ScratchDir::new("obs-acc");
    let tokens = Tokens::new("obsacc");
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let tokens_file = tokens.write_file(scratch.path());
    let log = scratch.path().join("graftd.log");
    let _daemon = Daemon::spawn(addr, &data, &tokens_file, &log, &[]);

    let owner = "obsorg";
    let repo = "accuracy";
    let full = format!("{owner}/{repo}");
    let (code, body) = create_repo(
        addr,
        &tokens.admin,
        &json!({"owner": owner, "name": repo, "mode": "primary"}),
    );
    assert_eq!(code, 201, "create repo: {body}");

    let url = auth_url(addr, owner, repo, &tokens.writer);
    let work = init_work(&scratch.path().join("work"));
    let _base = seed_commit(&work, "README.md", "base\n", "base commit");
    assert!(
        git_cmd(&work, &["push", url.as_str(), "main"])
            .status
            .success()
    );

    // 1. Auth denial (401) must increment runtime.http_auth_denied accurately.
    let (anon_code, _) = api(addr, "GET", "/api/v1/metrics", None, None);
    assert_eq!(anon_code, 401);
    let (mcode, m1) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(mcode, 200);
    assert!(
        m1["runtime"]["http_auth_denied"].as_u64().unwrap_or(0) >= 1,
        "runtime.http_auth_denied must record 401: {m1}"
    );

    // 2. Quarantine secret rejection must increment totals.quarantine_rejected == 1.
    let bad_work = init_work(&scratch.path().join("badwork"));
    assert!(
        git_cmd(&bad_work, &["fetch", url.as_str(), "main"])
            .status
            .success()
    );
    assert!(
        git_cmd(&bad_work, &["checkout", "-B", "bad", "FETCH_HEAD"])
            .status
            .success()
    );
    let fake_pat = ["ghp_", "0123456789abcdefghijklmnopqrstuvwxyz"].concat();
    let _bad = seed_commit(
        &bad_work,
        "secret.txt",
        &format!("token = {fake_pat}\n"),
        "oops secret",
    );
    let bad_push = git_cmd(&bad_work, &["push", url.as_str(), "HEAD:refs/for/main"]);
    assert!(!bad_push.status.success(), "secret push must be rejected");
    let (mcode2, m2) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(mcode2, 200);
    assert_eq!(
        m2["totals"]["quarantine_rejected"].as_u64(),
        Some(1),
        "quarantine_rejected must increment on secret reject: {m2}"
    );
    let snap = repo_snapshot(&m2, &full);
    assert_eq!(snap["counters"]["quarantine_rejected"].as_u64(), Some(1));

    // 3. POST /commits/{sha}/check-runs must enforce live policy_hash (412 on stale hash).
    let good_oid = seed_commit(
        &work,
        "feature.txt",
        "clean change\n",
        "feat: preserve trailers\n\nSpawn-Task: 1792\nSpawn-Objective: 4",
    );
    let push_ok = git_cmd(
        &work,
        &[
            "push",
            "-o",
            "title=feat: preserve trailers",
            "-o",
            "change-id=external-1792",
            url.as_str(),
            "HEAD:refs/for/main",
        ],
    );
    assert!(
        push_ok.status.success(),
        "clean push failed: {}",
        String::from_utf8_lossy(&push_ok.stderr)
    );
    let (cr_code, cr_body) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{full}/commits/{good_oid}/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({
            "check_id": "spawn-gate",
            "verdict": "pass",
            "policy_hash": "0000000000000000000000000000000000000000000000000000000000000000",
        })),
    );
    assert_eq!(
        cr_code, 412,
        "check-runs with stale policy_hash must return 412: {cr_body}"
    );

    // 4. Landing preserves Spawn-* trailers on the landed commit.
    let (lcode, landed) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{full}/changes/1/land"),
        Some(&tokens.admin),
        Some(&json!({})),
    );
    assert_eq!(lcode, 200, "land change: {landed}");
    let merged_oid = landed["merged_commit_oid"].as_str().expect("merged oid");
    let check_work = scratch.path().join("check-land");
    assert!(
        Command::new("git")
            .args(["clone", url.as_str(), check_work.to_str().unwrap()])
            .output()
            .unwrap()
            .status
            .success()
    );
    let msg_out = git_cmd(&check_work, &["log", "-1", "--format=%B", merged_oid]);
    assert!(msg_out.status.success());
    let landed_msg = String::from_utf8_lossy(&msg_out.stdout);
    assert!(
        landed_msg.contains("Spawn-Task: 1792") && landed_msg.contains("Spawn-Objective: 4"),
        "landed commit must preserve Spawn-* trailers: {landed_msg}"
    );

    // 5. Concurrent multi-writer lease acquire + release produces zero 5xx & clean state.
    let mut handles = Vec::new();
    for i in 0..4 {
        let tok = tokens.writer.clone();
        let full_c = full.clone();
        handles.push(std::thread::spawn(move || {
            let (c, v) = api(
                addr,
                "POST",
                &format!("/api/v1/repos/{full_c}/leases"),
                Some(&tok),
                Some(&json!({
                    "scope_kind": "path_prefix",
                    "scope_value": format!("src/worker_{i}/"),
                    "ttl_seconds": 300,
                })),
            );
            assert!(
                c == 200 || c == 201,
                "concurrent lease {i} failed ({c}): {v}"
            );
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    let (mcode3, m3) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(mcode3, 200);
    assert_eq!(m3["runtime"]["http_5xx"].as_u64(), Some(0));
    assert_log_timestamped(&log);
}

#[test]
fn test_webhook_delivery_and_bundle_budget_reclamation_metrics_e2e() {
    let scratch = ScratchDir::new("wb-bundle");
    let tokens = Tokens::new("wb");
    let scoped_reader = "obs-wb-scoped-other-0005".to_string();
    let tokens_file = tokens.write_file(scratch.path());
    let mut tok_list: Vec<Value> =
        serde_json::from_slice(&fs::read(&tokens_file).unwrap()).unwrap();
    tok_list.push(json!({
        "id": "tok-scoped-other",
        "token_sha256": sha256_hex(&scoped_reader),
        "principal": {"kind": "human", "login": "obs-scoped", "role": "read"},
        "role": "read",
        "repos": ["obsorg/other"],
        "status": "active",
        "created_at": "2026-01-01T00:00:00Z",
    }));
    fs::write(&tokens_file, serde_json::to_vec_pretty(&tok_list).unwrap()).unwrap();

    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let addr = free_addr();
    let log = scratch.path().join("graftd-1.log");
    let daemon1 = Daemon::spawn_with_env(
        addr,
        &data,
        &tokens_file,
        &log,
        &[],
        &[("GRAFT_ALLOW_LOOPBACK_WEBHOOKS", "1")],
    );

    let owner = "obsorg";
    let repo = "budgethook";
    let full = format!("{owner}/{repo}");
    for name in [repo, "other"] {
        let (code, body) = create_repo(
            addr,
            &tokens.admin,
            &json!({"owner": owner, "name": name, "default_branch": "main", "mode": "primary"}),
        );
        assert_eq!(code, 201, "create {name}: {body}");
    }
    let work = init_work(&scratch.path().join("work"));
    seed_commit(&work, "README.md", "bundle seed\n", "init bundle seed");
    let url = auth_url(addr, owner, repo, &tokens.writer);
    let push = git_cmd(&work, &["push", url.as_str(), "main"]);
    assert!(
        push.status.success(),
        "push main: {}",
        String::from_utf8_lossy(&push.stderr)
    );

    // Phase A: create static bundle and verify baseline metrics are zero.
    let maint_path = format!("/api/v1/repos/{full}/maintenance");
    let (mc, maint_refreshed) = api(
        addr,
        "POST",
        &maint_path,
        Some(&tokens.maintainer),
        Some(&json!({"refresh_bundle": true})),
    );
    assert_eq!(mc, 200, "refresh_bundle: {maint_refreshed}");
    assert_eq!(maint_refreshed["bundle_outcome"]["kind"], "refreshed");
    assert!(
        maint_refreshed["bundle_outcome"]["bundle_bytes"]
            .as_i64()
            .unwrap_or(0)
            > 0
    );

    let (m0c, m0) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(m0c, 200, "baseline metrics: {m0}");
    assert_eq!(m0["runtime"]["webhook_delivered"], json!(0));
    assert_eq!(m0["runtime"]["webhook_failed"], json!(0));
    assert_eq!(m0["runtime"]["webhook_dropped"], json!(0));
    assert_eq!(m0["totals"]["bundle_budget_skipped"], json!(0));
    assert_eq!(m0["totals"]["bundle_bytes_reclaimed"], json!(0));

    let ok_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ok_port = ok_listener.local_addr().unwrap().port();
    let ok_srv = std::thread::spawn(move || {
        let (mut s, _) = ok_listener.accept().unwrap();
        let mut buf = [0u8; 2048];
        let _ = s.read(&mut buf);
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    });
    let err_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let err_port = err_listener.local_addr().unwrap().port();
    let err_srv = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut s, _) = err_listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            );
        }
    });

    for hook_url in [
        format!("http://127.0.0.1:{ok_port}/ok"),
        format!("http://127.0.0.1:{err_port}/err"),
    ] {
        let (wc, wb) = api(
            addr,
            "POST",
            &format!("/api/v1/repos/{full}/webhooks"),
            Some(&tokens.maintainer),
            Some(&json!({"url": hook_url, "events": ["lease.acquired"]})),
        );
        assert_eq!(wc, 201, "create webhook: {wb}");
    }
    let (lc, lb) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{full}/leases"),
        Some(&tokens.writer),
        Some(&json!({"scope_kind": "path_prefix", "scope_value": "src/", "ttl_seconds": 60})),
    );
    assert_eq!(lc, 201, "acquire lease: {lb}");

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut m1 = json!({});
    while Instant::now() < deadline {
        let (c, v) = api(addr, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
        assert_eq!(c, 200);
        m1 = v;
        if m1["runtime"]["webhook_delivered"] == json!(1)
            && m1["runtime"]["webhook_failed"] == json!(1)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(m1["runtime"]["webhook_delivered"], json!(1), "{m1}");
    assert_eq!(m1["runtime"]["webhook_failed"], json!(1), "{m1}");
    assert_eq!(m1["runtime"]["webhook_dropped"], json!(0), "{m1}");
    ok_srv.join().unwrap();
    err_srv.join().unwrap();

    let bearer_writer = format!("Bearer {}", tokens.writer);
    let (pc1, ph1, pb1) =
        http_call(addr, "GET", "/metrics", &[], Some(&bearer_writer), &[]).expect("GET /metrics");
    assert_eq!(pc1, 200);
    assert!(
        ph1.iter()
            .any(|(k, v)| k == "content-type" && v.starts_with("text/plain; version=0.0.4")),
        "unexpected content-type: {ph1:?}"
    );
    let prom1 = String::from_utf8(pb1).unwrap();
    for line in [
        "graft_runtime_webhook_delivered_total 1",
        "graft_runtime_webhook_failed_total 1",
        "graft_runtime_webhook_dropped_total 0",
        "graft_bundle_budget_skipped_total 0",
        "graft_bundle_bytes_reclaimed_total 0",
    ] {
        assert!(
            prom1.lines().any(|l| l == line),
            "missing `{line}`:\n{prom1}"
        );
    }

    // Phase B: budget-capped maintenance reclaims stale bundles and persists metrics.
    drop(daemon1);
    let addr2 = free_addr();
    let log2 = scratch.path().join("graftd-2.log");
    let daemon2 = Daemon::spawn_with_env(
        addr2,
        &data,
        &tokens_file,
        &log2,
        &[],
        &[("GRAFT_BUNDLE_MAX_REPO_BYTES", "1")],
    );
    let (sc, maint_skipped) = api(
        addr2,
        "POST",
        &maint_path,
        Some(&tokens.maintainer),
        Some(&json!({"refresh_bundle": true})),
    );
    assert_eq!(sc, 200, "skipped_budget: {maint_skipped}");
    assert_eq!(maint_skipped["bundle_outcome"]["kind"], "skipped_budget");
    let reclaimed = maint_skipped["bundle_outcome"]["reclaimed_bytes"]
        .as_u64()
        .expect("reclaimed_bytes");
    assert!(
        reclaimed > 0,
        "expected reclaimed_bytes > 0: {maint_skipped}"
    );

    let (m2c, m2) = api(addr2, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(m2c, 200, "metrics after budget skip: {m2}");
    assert_eq!(m2["totals"]["bundle_budget_skipped"], json!(1));
    assert_eq!(m2["totals"]["bundle_bytes_reclaimed"], json!(reclaimed));
    let snap2 = repo_snapshot(&m2, &full);
    assert_eq!(snap2["counters"]["bundle_budget_skipped"], json!(1));
    assert_eq!(
        snap2["counters"]["bundle_bytes_reclaimed"],
        json!(reclaimed)
    );
    assert_eq!(m2["runtime"]["webhook_delivered"], json!(0));
    assert_eq!(m2["runtime"]["webhook_failed"], json!(0));
    assert_eq!(m2["runtime"]["webhook_dropped"], json!(0));

    let (pc2, _, pb2) =
        http_call(addr2, "GET", "/metrics", &[], Some(&bearer_writer), &[]).expect("GET /metrics");
    assert_eq!(pc2, 200);
    let prom2 = String::from_utf8(pb2).unwrap();
    let reclaimed_line = format!("graft_bundle_bytes_reclaimed_total {reclaimed}");
    for line in [
        "# TYPE graft_runtime_webhook_delivered_total counter",
        "# TYPE graft_runtime_webhook_failed_total counter",
        "# TYPE graft_runtime_webhook_dropped_total counter",
        "# TYPE graft_bundle_budget_skipped_total counter",
        "# TYPE graft_bundle_bytes_reclaimed_total counter",
        "graft_runtime_webhook_delivered_total 0",
        "graft_runtime_webhook_failed_total 0",
        "graft_runtime_webhook_dropped_total 0",
        "graft_bundle_budget_skipped_total 1",
        reclaimed_line.as_str(),
    ] {
        assert!(
            prom2.lines().any(|l| l == line),
            "missing `{line}`:\n{prom2}"
        );
    }

    // Scoped reader restricted to obsorg/other must not see obsorg/budgethook bundle totals.
    let (sm_code, sm) = api(addr2, "GET", "/api/v1/metrics", Some(&scoped_reader), None);
    assert_eq!(sm_code, 200, "scoped metrics: {sm}");
    assert_eq!(sm["totals"]["bundle_budget_skipped"], json!(0));
    assert_eq!(sm["totals"]["bundle_bytes_reclaimed"], json!(0));

    // Restart persists repo bundle budget counters via .runtime.json sidecar.
    drop(daemon2);
    let addr3 = free_addr();
    let log3 = scratch.path().join("graftd-3.log");
    let _daemon3 = Daemon::spawn(addr3, &data, &tokens_file, &log3, &[]);
    let (m3c, m3) = api(addr3, "GET", "/api/v1/metrics", Some(&tokens.writer), None);
    assert_eq!(m3c, 200, "metrics after restart: {m3}");
    assert_eq!(m3["totals"]["bundle_budget_skipped"], json!(1));
    assert_eq!(m3["totals"]["bundle_bytes_reclaimed"], json!(reclaimed));
    assert_log_timestamped(&log);
}
