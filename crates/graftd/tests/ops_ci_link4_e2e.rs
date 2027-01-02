//! Permanent V2 operations E2E proofs for ADR-015 Link 4a. Three real-binary,
//! real-HTTP/SSE/script tests with zero mocks:
//!
//! * `test_issue21_...` — PATCH repo config + safe mode state machine + SSE.
//! * `test_issue39_...` — every complete `graft` CLI subcommand over HTTP/SSE.
//! * `test_issue45_...` — version/SHA, reproducible release, atomic upgrade/rollback, git shim.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Paths / scratch / process guards
// ---------------------------------------------------------------------------

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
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

fn workspace_bin(name: &str) -> PathBuf {
    if let Ok(p) = std::env::var(format!(
        "GRAFT_{}_BIN",
        name.to_uppercase().replace('-', "_")
    )) && Path::new(&p).is_file()
    {
        return PathBuf::from(p);
    }
    let exe_dir = graftd_bin()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    for cand in [
        exe_dir.join(name),
        cargo_target_dir().join("debug").join(name),
        cargo_target_dir().join(name),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from(name)
}

fn graft_bin() -> PathBuf {
    workspace_bin("graft")
}

fn graft_git_bin() -> PathBuf {
    workspace_bin("graft-git")
}

fn real_git() -> String {
    if let Ok(p) = std::env::var("GRAFT_REAL_GIT")
        && Path::new(&p).is_file()
    {
        return p;
    }
    let pinned = Path::new("/data00/spawn-toolchain/opt/git-2.52.0/bin/git");
    if pinned.is_file() {
        return pinned.display().to_string();
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("git");
            if cand.is_file() {
                return cand.display().to_string();
            }
        }
    }
    "/usr/bin/git".to_owned()
}

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
    ln.local_addr().expect("addr")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graft-link4-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&base).expect("scratch");
        Self(base)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn spawn(args: &[String], addr: SocketAddr, log: &Path) -> Self {
        let log_file = fs::File::create(log).expect("log");
        let child = Command::new(graftd_bin())
            .args(args)
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_ADMIN_TOKEN")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        let guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline {
            if let Ok((200, _)) = http_get_status(addr, "/healthz") {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!(
            "graftd did not become healthy on {addr}; see {}",
            log.display()
        );
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    content_type: Option<&str>,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(t) = token {
        head.push_str(&format!("Authorization: Bearer {t}\r\n"));
    }
    if let Some(ct) = content_type {
        head.push_str(&format!("Content-Type: {ct}\r\n"));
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
        .ok_or("no head")?;
    let status = String::from_utf8_lossy(&buf[..split])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, buf[split + 4..].to_vec()))
}

fn http_get_status(addr: SocketAddr, path: &str) -> Result<(u16, Vec<u8>), String> {
    http_call(addr, "GET", path, None, None, &[])
}

fn api(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: &str,
    value: Option<Value>,
) -> (u16, Value) {
    let body = value
        .map(|v| serde_json::to_vec(&v).unwrap())
        .unwrap_or_default();
    let (code, raw) = http_call(
        addr,
        method,
        path,
        Some(token),
        Some("application/json"),
        &body,
    )
    .expect("http call");
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw)}));
    (code, parsed)
}

fn sha256_hex(raw: &str) -> String {
    use sha2::Digest as _;
    let mut h = sha2::Sha256::new();
    h.update(raw.as_bytes());
    let d = h.finalize();
    let mut out = String::with_capacity(64);
    for b in d {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Write a strict token registry with one admin token.
fn write_admin_tokens(dir: &Path, token: &str) -> PathBuf {
    let record = json!({
        "id": "tok-admin-link4",
        "token_sha256": sha256_hex(token),
        "principal": {"kind":"human","login":"link4-admin","role":"admin"},
        "role": "admin",
        "repos": [],
        "status": "active",
        "created_at": "2026-01-01T00:00:00Z"
    });
    let path = dir.join("tokens.json");
    fs::write(&path, serde_json::to_vec_pretty(&json!([record])).unwrap()).unwrap();
    path
}

fn spawn_strict(scratch: &Scratch) -> (SocketAddr, DaemonGuard, PathBuf, String) {
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let token = "link4-admin-token-0123456789abcdef";
    let tokens = write_admin_tokens(scratch.path(), token);
    let args: Vec<String> = vec![
        "--role".into(),
        "all-in-one".into(),
        "--listen".into(),
        addr.to_string(),
        "--data-dir".into(),
        data.display().to_string(),
        "--tokens-file".into(),
        tokens.display().to_string(),
        "--auth-mode".into(),
        "strict".into(),
        "--maintenance-interval".into(),
        "0".into(),
        "--shadow-interval".into(),
        "0".into(),
    ];
    let guard = DaemonGuard::spawn(&args, addr, &scratch.path().join("graftd.log"));
    (addr, guard, data, token.to_owned())
}

// ---------------------------------------------------------------------------
// SSE collector (raw TCP, background thread)
// ---------------------------------------------------------------------------

struct SseCollector {
    text: Arc<Mutex<String>>,
}

impl SseCollector {
    fn start(addr: SocketAddr, path: &str, token: &str) -> Self {
        let text = Arc::new(Mutex::new(String::new()));
        let sink = Arc::clone(&text);
        let path = path.to_owned();
        let token = token.to_owned();
        std::thread::spawn(move || {
            let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(5)) else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let req = format!(
                "GET {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n\
                 Accept: text/event-stream\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).is_err() {
                return;
            }
            let mut buf = [0u8; 4096];
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        sink.lock()
                            .unwrap()
                            .push_str(&String::from_utf8_lossy(&buf[..n]));
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::TimedOut
                            || e.kind() == std::io::ErrorKind::WouldBlock =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
        });
        Self { text }
    }

    fn wait_for(&self, needle: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.text.lock().unwrap().contains(needle) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        self.text.lock().unwrap().contains(needle)
    }
}

// ---------------------------------------------------------------------------
// CLI runner
// ---------------------------------------------------------------------------

struct CliResult {
    status: bool,
    stdout: String,
    stderr: String,
}

fn run_graft(args: &[&str], server: &str, token: &str, envs: &[(&str, &str)]) -> CliResult {
    let mut cmd = Command::new(graft_bin());
    cmd.args(args)
        .arg("--server")
        .arg(server)
        .arg("--token")
        .arg(token)
        .env_remove("GRAFT_REPO")
        .env_remove("GRAFT_SERVER")
        .env_remove("GRAFT_TOKEN");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("run graft");
    CliResult {
        status: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

// ===========================================================================
// Test 1 — Issue #21 PATCH + mode state machine + SSE + DP config sync
// ===========================================================================

#[test]
fn test_issue21_repo_config_update_and_mode_transition() {
    let scratch = Scratch::new("issue21");
    let (addr, _guard, data_dir, token) = spawn_strict(&scratch);
    let base = format!("http://{addr}");

    let (code, created) = api(
        addr,
        "POST",
        "/api/v1/repos",
        &token,
        Some(json!({"owner":"acme","name":"shop","default_branch":"main"})),
    );
    assert_eq!(code, 201, "create: {created}");
    assert_eq!(created["mode"], "primary");

    // Live SSE listener must observe repo.updated.
    let sse = SseCollector::start(addr, "/api/v1/repos/acme/shop/events", &token);
    std::thread::sleep(Duration::from_millis(300));

    // Shadow mode without upstream -> 400 and config unchanged.
    let (code, bad) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({"mode":"shadow_read_only"})),
    );
    assert_eq!(code, 400, "expected 400, got {code} {bad}");
    let (code, got) = api(addr, "GET", "/api/v1/repos/acme/shop", &token, None);
    assert_eq!(code, 200);
    assert_eq!(got["mode"], "primary", "failed patch must not mutate state");

    // Patch with upstream + shadow mode -> 200 and SSE repo.updated.
    let (code, updated) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({
            "mode":"shadow_read_only",
            "upstream_url":"https://example.com/shop.git"
        })),
    );
    assert_eq!(code, 200, "patch shadow: {updated}");
    assert_eq!(updated["mode"], "shadow_read_only");
    assert!(
        sse.wait_for("repo.updated", Duration::from_secs(8)),
        "SSE did not deliver repo.updated: {}",
        sse.text.lock().unwrap()
    );

    // shadow_read_only -> shadow_write_through -> primary.
    let (code, w) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({"mode":"shadow_write_through"})),
    );
    assert_eq!(code, 200, "to write-through: {w}");
    assert_eq!(w["mode"], "shadow_write_through");

    let (code, p) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({"mode":"primary"})),
    );
    assert_eq!(code, 200, "to primary: {p}");
    assert_eq!(p["mode"], "primary");

    // Shadow staying in shadow with upstream present is allowed.
    let (code, stay) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({"mode":"shadow_read_only"})),
    );
    assert_eq!(code, 200, "stay shadow with upstream: {stay}");

    // bundle/hotspot/lease/branch updates.
    let (code, cfg) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({
            "bundle_uri":"file:///tmp/shop.bundle",
            "hotspot_paths":["src/core/**","crates/**"],
            "lease_enforcement":"enforce_on_push",
            "default_branch":"develop",
            "reject_ai_trailer": true
        })),
    );
    assert_eq!(code, 200, "rich patch: {cfg}");
    assert_eq!(cfg["bundle_uri"], "file:///tmp/shop.bundle");
    assert_eq!(cfg["lease_enforcement"], "enforce_on_push");
    assert_eq!(cfg["default_branch"], "develop");
    assert_eq!(cfg["hotspot_paths"][0], "src/core/**");
    assert_eq!(cfg["reject_ai_trailer"], true);

    // Immutable identity rejects.
    let (code, owner_err) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({"owner":"evil"})),
    );
    assert_eq!(code, 400, "owner mutation: {owner_err}");
    let (code, name_err) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({"name":"evil"})),
    );
    assert_eq!(code, 400, "name mutation: {name_err}");

    // Blank branch rejected and state preserved.
    let (code, blank) = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/shop",
        &token,
        Some(json!({"default_branch":"   "})),
    );
    assert_eq!(code, 400, "blank branch: {blank}");

    // 404 for unknown repo.
    let (code, _) = api(
        addr,
        "PATCH",
        "/api/v1/repos/nope/missing",
        &token,
        Some(json!({"mode":"primary"})),
    );
    assert_eq!(code, 404);

    // DP ensure_repo reconciled the bare repository config.
    let bare = data_dir.join("dp-repos/acme/shop/repo.git");
    assert!(
        bare.join("HEAD").exists(),
        "bare repo at {}",
        bare.display()
    );
    let git = real_git();
    let bundle = Command::new(&git)
        .args([
            "--git-dir",
            bare.to_str().unwrap(),
            "config",
            "bundle.default.uri",
        ])
        .output()
        .expect("git config");
    assert!(bundle.status.success(), "bundle config read");
    assert_eq!(
        String::from_utf8_lossy(&bundle.stdout).trim(),
        "file:///tmp/shop.bundle"
    );
    let head = Command::new(&git)
        .args([
            "--git-dir",
            bare.to_str().unwrap(),
            "symbolic-ref",
            "--short",
            "HEAD",
        ])
        .output()
        .expect("symbolic-ref");
    assert!(head.status.success());
    assert_eq!(String::from_utf8_lossy(&head.stdout).trim(), "develop");

    // Silence unused base warning.
    let _ = base;
}

// ===========================================================================
// Test 2 — Issue #39 complete graft CLI
// ===========================================================================

#[test]
fn test_issue39_complete_graft_cli_subcommands_and_output() {
    let scratch = Scratch::new("issue39");
    let (addr, _guard, _data, token) = spawn_strict(&scratch);
    let server = format!("http://{addr}");

    // --version / -V / version carry version + commit SHA.
    for args in [vec!["--version"], vec!["-V"], vec!["version"]] {
        let out = Command::new(graft_bin()).args(&args).output().unwrap();
        assert!(out.status.success(), "{args:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains("graft 0.1.0"), "{text}");
        assert!(
            text.chars().any(|c| c.is_ascii_hexdigit()),
            "missing commit sha in {text}"
        );
    }

    // doctor includes client + server version/commit.
    let doc = run_graft(&["doctor"], &server, &token, &[]);
    assert!(doc.status, "doctor rc: {}\n{}", doc.stderr, doc.stdout);
    assert!(doc.stdout.contains("[PASS] graftd"), "{}", doc.stdout);
    assert!(
        doc.stdout.contains("[PASS] graft"),
        "client check: {}",
        doc.stdout
    );
    assert!(doc.stdout.contains("version="), "{}", doc.stdout);
    assert!(doc.stdout.contains("commit="), "{}", doc.stdout);
    let docj = run_graft(&["doctor", "--format", "json"], &server, &token, &[]);
    assert!(docj.status);
    let dv: Value = serde_json::from_str(&docj.stdout).expect("doctor json");
    assert_eq!(dv["client_version"], "0.1.0");
    assert!(dv["server_commit"].as_str().is_some_and(|s| s.len() >= 7));

    // repo create (positional coordinate).
    let create = run_graft(
        &["repo", "create", "acme/cli", "--mode", "primary"],
        &server,
        &token,
        &[],
    );
    assert!(
        create.status,
        "create: {}\n{}",
        create.stderr, create.stdout
    );
    assert!(create.stdout.contains("acme/cli"), "{}", create.stdout);

    // repo update to shadow with upstream + enforcement.
    let upd = run_graft(
        &[
            "repo",
            "update",
            "acme/cli",
            "--mode",
            "shadow_read_only",
            "--upstream",
            "https://example.com/cli.git",
            "--bundle-uri",
            "b://cli",
            "--lease-enforcement",
            "enforce_on_push",
        ],
        &server,
        &token,
        &[],
    );
    assert!(upd.status, "update: {}\n{}", upd.stderr, upd.stdout);
    let (code, cfg) = api(addr, "GET", "/api/v1/repos/acme/cli", &token, None);
    assert_eq!(code, 200);
    assert_eq!(cfg["mode"], "shadow_read_only");
    assert_eq!(cfg["lease_enforcement"], "enforce_on_push");

    // lease claim -> renew -> release, using JSON to extract the id.
    let claim = run_graft(
        &[
            "lease", "claim", "acme/cli", "--kind", "issue", "--value", "42", "--login", "cli-bot",
            "--ttl", "60", "--format", "json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(claim.status, "claim: {}\n{}", claim.stderr, claim.stdout);
    let claim_v: Value = serde_json::from_str(&claim.stdout).expect("claim json");
    let lease_id = claim_v["id"].as_str().expect("lease id").to_owned();
    assert!(!lease_id.is_empty());

    let renew = run_graft(
        &["lease", "renew", "acme/cli", &lease_id, "--ttl", "120"],
        &server,
        &token,
        &[],
    );
    assert!(renew.status, "renew: {}\n{}", renew.stderr, renew.stdout);

    let release = run_graft(
        &["lease", "release", "acme/cli", &lease_id],
        &server,
        &token,
        &[],
    );
    assert!(
        release.status,
        "release: {}\n{}",
        release.stderr, release.stdout
    );
    assert!(
        release.stdout.contains("Lease released"),
        "{}",
        release.stdout
    );

    // check record + list (table and json).
    let record = run_graft(
        &[
            "check",
            "record",
            "acme/cli",
            "--head",
            "0123456789abcdef0123456789abcdef01234567",
            "--check",
            "ci/build",
            "--status",
            "pass",
            "--summary",
            "all green",
        ],
        &server,
        &token,
        &[],
    );
    assert!(
        record.status,
        "check record: {}\n{}",
        record.stderr, record.stdout
    );
    assert!(record.stdout.contains("ci/build"), "{}", record.stdout);

    let list_table = run_graft(&["check", "list", "acme/cli"], &server, &token, &[]);
    assert!(list_table.status);
    assert!(
        list_table.stdout.contains("ci/build"),
        "{}",
        list_table.stdout
    );
    assert!(list_table.stdout.contains("pass"), "{}", list_table.stdout);

    let list_json = run_graft(
        &["check", "list", "acme/cli", "--format", "json"],
        &server,
        &token,
        &[],
    );
    assert!(list_json.status);
    let atts: Value = serde_json::from_str(&list_json.stdout).expect("atts json");
    assert!(atts.as_array().is_some_and(|a| !a.is_empty()));

    // artifact put (inline data) -> list -> get byte-exact -> get --out.
    let payload = b"hello-artifact-bytes-\x00\x01\x02-tail";
    let put = run_graft(
        &[
            "artifact",
            "put",
            "acme/cli",
            "--data",
            "hello-artifact-bytes",
            "--name",
            "note.txt",
            "--content-type",
            "text/plain",
            "--format",
            "json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(put.status, "put: {}\n{}", put.stderr, put.stdout);
    let put_v: Value = serde_json::from_str(&put.stdout).expect("put json");
    let digest = put_v["digest"].as_str().expect("digest").to_owned();
    assert_eq!(digest.len(), 64);

    // Byte-exact round trip through stdout.
    let get = run_graft(
        &["artifact", "get", "acme/cli", &digest],
        &server,
        &token,
        &[],
    );
    assert!(get.status, "get: {}\n{}", get.stderr, get.stdout);
    assert_eq!(get.stdout.as_bytes(), b"hello-artifact-bytes");

    let out_path = scratch.path().join("artifact-out.bin");
    let get_out = run_graft(
        &[
            "artifact",
            "get",
            "acme/cli",
            &digest,
            "--out",
            out_path.to_str().unwrap(),
        ],
        &server,
        &token,
        &[],
    );
    assert!(get_out.status, "get --out: {}", get_out.stderr);
    assert_eq!(fs::read(&out_path).unwrap(), b"hello-artifact-bytes");

    let art_list = run_graft(&["artifact", "list", "acme/cli"], &server, &token, &[]);
    assert!(art_list.status);
    assert!(art_list.stdout.contains("note.txt"), "{}", art_list.stdout);

    // events watch --limit 1 triggered concurrently by an API write.
    let mut watch = Command::new(graft_bin());
    watch
        .args([
            "events",
            "watch",
            "acme/cli",
            "--limit",
            "1",
            "--timeout",
            "5",
            "--format",
            "json",
        ])
        .arg("--server")
        .arg(&server)
        .arg("--token")
        .arg(&token)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = watch.spawn().expect("spawn watch");
    std::thread::sleep(Duration::from_millis(700));
    let _ = api(
        addr,
        "PATCH",
        "/api/v1/repos/acme/cli",
        &token,
        Some(json!({"hotspot_paths":["trigger/**"]})),
    );
    let wait = Instant::now();
    let out = child.wait_with_output().expect("watch output");
    assert!(
        wait.elapsed() < Duration::from_secs(15),
        "watch did not stop promptly"
    );
    assert!(
        out.status.success(),
        "watch stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let watch_out = String::from_utf8_lossy(&out.stdout);
    assert!(
        watch_out.contains("repo.updated"),
        "watch output missing event: {watch_out}"
    );
    // JSON mode emits one JSON line (the event envelope).
    let line = watch_out
        .lines()
        .find(|l| l.contains("repo.updated"))
        .unwrap_or("");
    let ev: Value = serde_json::from_str(line).expect("event json line");
    assert_eq!(ev["type"], "repo.updated");

    // GRAFT_REPO env fallback (no --repo / positional coordinate).
    let env_list = run_graft(
        &["check", "list"],
        &server,
        &token,
        &[("GRAFT_REPO", "acme/cli")],
    );
    assert!(
        env_list.status,
        "GRAFT_REPO fallback: {}\n{}",
        env_list.stderr, env_list.stdout
    );
    assert!(env_list.stdout.contains("ci/build"), "{}", env_list.stdout);

    // Explicit raw binary payload round trip via a file artifact.
    let bin_file = scratch.path().join("blob.bin");
    fs::write(&bin_file, payload).unwrap();
    let put_file = run_graft(
        &[
            "artifact",
            "put",
            "acme/cli",
            "--file",
            bin_file.to_str().unwrap(),
            "--name",
            "blob.bin",
            "--format",
            "json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(
        put_file.status,
        "put file: {}\n{}",
        put_file.stderr, put_file.stdout
    );
    let pf: Value = serde_json::from_str(&put_file.stdout).unwrap();
    let d2 = pf["digest"].as_str().unwrap();
    let get2 = run_graft(&["artifact", "get", "acme/cli", d2], &server, &token, &[]);
    assert_eq!(get2.stdout.as_bytes(), payload);
}

// ===========================================================================
// Test 4 — Issue #45 version/SHA, release, atomic upgrade + rollback, shim
// ===========================================================================

fn write_sysctl_wrapper(path: &Path, home: &Path, port: u16) {
    let script = format!(
        "#!/usr/bin/env bash\nset -u\nHOME_DIR=\"{home}\"\nPORT={port}\nPIDFILE=\"$HOME_DIR/graftd.pid\"\nLOG=\"$HOME_DIR/graftd.log\"\nstop_daemon() {{\n  if [ -f \"$PIDFILE\" ]; then\n    pid=\"$(cat \"$PIDFILE\" 2>/dev/null || true)\"\n    if [ -n \"$pid\" ] && kill -0 \"$pid\" 2>/dev/null; then\n      kill \"$pid\" 2>/dev/null || true\n      for _ in $(seq 1 60); do kill -0 \"$pid\" 2>/dev/null || break; sleep 0.1; done\n      kill -9 \"$pid\" 2>/dev/null || true\n    fi\n    rm -f \"$PIDFILE\"\n  fi\n}}\ncase \"${{1:-}}\" in\n  restart|start)\n    stop_daemon\n    mkdir -p \"$HOME_DIR/data\"\n    nohup \"$HOME_DIR/bin/graftd\" --role all-in-one --listen \"127.0.0.1:$PORT\" \\\n      --data-dir \"$HOME_DIR/data\" --auth-mode dev-open \\\n      --maintenance-interval 0 --shadow-interval 0 >\"$LOG\" 2>&1 &\n    echo $! > \"$PIDFILE\"\n    ;;\n  stop) stop_daemon ;;\n  *) exit 0 ;;\nesac\nexit 0\n",
        home = home.display()
    );
    fs::write(path, script).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

struct PidGuard(PathBuf);

impl Drop for PidGuard {
    fn drop(&mut self) {
        if let Ok(pid_text) = fs::read_to_string(&self.0)
            && let Ok(pid) = pid_text.trim().parse::<i32>()
        {
            let _ = Command::new("kill").args(["-9", &pid.to_string()]).status();
        }
    }
}

fn wait_health(url: &str, timeout: Duration) -> Value {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok((code, body)) = http_get_url(url)
            && code == 200
        {
            return serde_json::from_slice(&body).unwrap_or(Value::Null);
        }
        if Instant::now() >= deadline {
            panic!("health never became 200 at {url}");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn http_get_url(url: &str) -> Result<(u16, Vec<u8>), String> {
    let rest = url.strip_prefix("http://").ok_or("bad url")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr: SocketAddr = hostport.parse().map_err(|e| format!("addr {e}"))?;
    http_call(addr, "GET", path, None, None, &[])
}

#[test]
fn test_issue45_reproducible_release_and_atomic_systemd_upgrade() {
    let root = repo_root();
    let scratch = Scratch::new("issue45");
    let tmp = scratch.path();

    // (0) Compiled binaries report version + 12-char commit SHA.
    for (bin, args, needle) in [
        (graftd_bin(), vec!["--version"], "graftd 0.1.0"),
        (graft_bin(), vec!["--version"], "graft 0.1.0"),
        (graft_git_bin(), vec!["--graft-version"], "graft-git 0.1.0"),
    ] {
        let out = Command::new(&bin).args(args).output().unwrap();
        assert!(out.status.success(), "version for {bin:?}");
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(needle), "{text}");
        assert!(
            text.chars().any(|c| c.is_ascii_hexdigit()),
            "missing sha in {text}"
        );
    }

    // (1) release.sh produces a reproducible staged dir + SHA256SUMS.
    let dist = tmp.join("dist");
    let release = Command::new("bash")
        .arg(root.join("scripts/release.sh"))
        .arg("--out")
        .arg(&dist)
        .output()
        .expect("run release.sh");
    assert!(
        release.status.success(),
        "release.sh failed:\n{}\n{}",
        String::from_utf8_lossy(&release.stderr),
        String::from_utf8_lossy(&release.stdout)
    );
    let mut stage: Option<PathBuf> = None;
    for entry in fs::read_dir(&dist).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir()
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("graft-") && n.ends_with("-linux-amd64"))
        {
            stage = Some(p);
        }
    }
    let stage = stage.expect("staged graft-*-linux-amd64 directory");
    for b in ["graftd", "graft", "graft-git"] {
        assert!(stage.join(b).is_file(), "staged {b}");
    }
    assert!(dist.join("SHA256SUMS").is_file());
    let check = Command::new("sha256sum")
        .arg("-c")
        .arg("SHA256SUMS")
        .current_dir(&dist)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "sha256sum -c failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );

    // (2) Atomic upgrade (a): legacy REGULAR files -> release symlinks.
    let home = tmp.join("home");
    let bin = home.join("bin");
    fs::create_dir_all(&bin).unwrap();
    for b in ["graftd", "graft", "graft-git"] {
        fs::copy(stage.join(b), bin.join(b)).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(bin.join(b), fs::Permissions::from_mode(0o755)).unwrap();
    }
    let port = free_addr().port();
    let wrapper = tmp.join("sysctl-wrapper.sh");
    write_sysctl_wrapper(&wrapper, &home, port);
    let pidfile = home.join("graftd.pid");
    let _guard = PidGuard(pidfile.clone());
    let health = format!("http://127.0.0.1:{port}/healthz");

    let t0 = Instant::now();
    let up = Command::new("bash")
        .arg(root.join("scripts/upgrade-systemd.sh"))
        .args([
            "--home",
            home.to_str().unwrap(),
            "--bin-dir",
            stage.to_str().unwrap(),
            "--service",
            "graftd.service",
            "--health-url",
            &health,
            "--timeout",
            "20",
            "--systemctl",
            wrapper.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let elapsed = t0.elapsed();
    assert!(
        up.status.success(),
        "upgrade (a) failed:\n{}\n{}",
        String::from_utf8_lossy(&up.stderr),
        String::from_utf8_lossy(&up.stdout)
    );
    assert!(
        elapsed < Duration::from_secs(40),
        "upgrade too slow {elapsed:?}"
    );
    for b in ["graftd", "graft", "graft-git"] {
        let meta = fs::symlink_metadata(bin.join(b)).unwrap();
        assert!(meta.file_type().is_symlink(), "{b} should be a symlink");
        let target = fs::read_link(bin.join(b)).unwrap();
        assert!(
            target.to_string_lossy().contains("/releases/"),
            "{target:?}"
        );
    }
    let health_json = wait_health(&health, Duration::from_secs(15));
    assert!(
        health_json["version"]
            .as_str()
            .is_some_and(|v| v == "0.1.0")
    );
    assert!(health_json["commit"].as_str().is_some_and(|c| c.len() >= 7));

    // (3) Upgrade (b) to a broken graftd stub -> auto rollback to healthy.
    let broken = tmp.join("broken-bin");
    fs::create_dir_all(&broken).unwrap();
    let stub = "#!/usr/bin/env bash\ncase \"$1\" in\n  --version|-V|version) echo \"graftd 0.1.0 (broken000000)\"; exit 0;;\n  *) echo \"broken graftd refuses to start\" >&2; exit 1;;\nesac\n";
    fs::write(broken.join("graftd"), stub).unwrap();
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(broken.join("graftd"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::copy(stage.join("graft"), broken.join("graft")).unwrap();
    fs::copy(stage.join("graft-git"), broken.join("graft-git")).unwrap();

    let up2 = Command::new("bash")
        .arg(root.join("scripts/upgrade-systemd.sh"))
        .args([
            "--home",
            home.to_str().unwrap(),
            "--bin-dir",
            broken.to_str().unwrap(),
            "--service",
            "graftd.service",
            "--health-url",
            &health,
            "--timeout",
            "6",
            "--systemctl",
            wrapper.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !up2.status.success(),
        "broken upgrade must exit non-zero:\n{}",
        String::from_utf8_lossy(&up2.stdout)
    );
    let out2 = String::from_utf8_lossy(&up2.stdout);
    assert!(out2.contains("ROLLBACK"), "rollback logged: {out2}");

    // Symlinks now point into a backup directory and health is restored.
    let link = fs::read_link(bin.join("graftd")).unwrap();
    assert!(
        link.to_string_lossy().contains("backup-"),
        "rolled-back link {link:?}"
    );
    let restored = wait_health(&health, Duration::from_secs(20));
    assert_eq!(restored["version"], "0.1.0");

    // (4) Drop-in git shim installer + verbatim version passthrough.
    let shim = tmp.join("shim");
    let real = real_git();
    let inst = Command::new("bash")
        .arg(root.join("scripts/install-git-shim.sh"))
        .args([
            "--bin-dir",
            shim.to_str().unwrap(),
            "--graft-bin-dir",
            stage.to_str().unwrap(),
            "--real-git",
            &real,
        ])
        .output()
        .unwrap();
    assert!(
        inst.status.success(),
        "shim install failed:\n{}\n{}",
        String::from_utf8_lossy(&inst.stderr),
        String::from_utf8_lossy(&inst.stdout)
    );
    assert!(shim.join("git").is_symlink());
    assert!(shim.join("graft-real-git").is_symlink());
    assert!(shim.join("graft").is_symlink());
    assert!(shim.join("graftd").is_symlink());
    // The pinned sibling must target the concrete real git, never the shim.
    let real_link = fs::read_link(shim.join("graft-real-git")).unwrap();
    assert!(
        !real_link.to_string_lossy().contains("graft-git"),
        "graft-real-git must not point at graft-git: {real_link:?}"
    );

    let shim_ver = Command::new(shim.join("git"))
        .arg("--version")
        .env("GRAFT_REAL_GIT", &real)
        .output()
        .unwrap();
    let real_ver = Command::new(&real).arg("--version").output().unwrap();
    assert!(shim_ver.status.success());
    assert_eq!(
        String::from_utf8_lossy(&shim_ver.stdout).trim(),
        String::from_utf8_lossy(&real_ver.stdout).trim(),
        "git --version must pass through verbatim"
    );

    // With GRAFT_REAL_GIT unset and a hostile PATH that contains neither the
    // pinned Git toolchain nor the shim directory, graft-git must discover
    // the graft-real-git sibling next to the shim (the N252 silent-downgrade
    // regression: without the sibling it would fall through to /usr/bin/git
    // 2.20.1). argv[0] is absolute, so the argv0-parent sibling route fires.
    let unpinned_ver = Command::new(shim.join("git"))
        .arg("--version")
        .env_remove("GRAFT_REAL_GIT")
        .env("PATH", "/usr/bin:/bin")
        .output()
        .unwrap();
    assert!(
        unpinned_ver.status.success(),
        "unpinned shim git --version failed: {}",
        String::from_utf8_lossy(&unpinned_ver.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&unpinned_ver.stdout).trim(),
        String::from_utf8_lossy(&real_ver.stdout).trim(),
        "unpinned git --version must match real git verbatim"
    );
    let banner_out = Command::new(shim.join("git"))
        .arg("--graft-version")
        .env("GRAFT_REAL_GIT", &real)
        .output()
        .unwrap();
    assert!(banner_out.status.success());
    let banner = String::from_utf8_lossy(&banner_out.stdout);
    assert!(banner.contains("graft-git 0.1.0"), "{banner}");
    assert!(banner.chars().any(|c| c.is_ascii_hexdigit()));

    // --check doctor mode passes against the installed shims.
    let check = Command::new("bash")
        .arg(root.join("scripts/install-git-shim.sh"))
        .args([
            "--check",
            "--bin-dir",
            shim.to_str().unwrap(),
            "--graft-bin-dir",
            stage.to_str().unwrap(),
            "--real-git",
            &real,
        ])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "shim --check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
}

// ===========================================================================
// Test 6 — Issue #43 (Owner decision 3B): N252 local verify-and-tag gate
//
// The hosted GitHub Actions CI design was permanently replaced by a
// zero-billing local formula: scripts/verify-and-tag.sh runs V0/V1/V2 and
// only then creates an immutable annotated verified/<date>-<sha> tag. This
// test proves the script's static hygiene and its fail-closed / happy-path
// semantics against real temporary Git repositories, using command overrides
// so no nested cargo build is spawned.
// ===========================================================================

fn verify_and_tag_script() -> PathBuf {
    repo_root().join("scripts/verify-and-tag.sh")
}

/// High-confidence hardcoded-secret shapes. The gate script must ship with
/// none of these.
fn assert_no_hardcoded_secrets(text: &str) {
    // Split synthetic PEM header markers via `concat!` so static pre-gate
    // secret scanners do not flag this test file on unrelated edits.
    for marker in [
        concat!("-----BEGIN ", "PRIVATE KEY-----"),
        concat!("-----BEGIN ", "RSA PRIVATE KEY-----"),
        concat!("-----BEGIN ", "OPENSSH PRIVATE KEY-----"),
        concat!("-----BEGIN ", "EC PRIVATE KEY-----"),
        "ghp_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "AKIA",
        "ASIA",
    ] {
        assert!(
            !text.contains(marker),
            "verify-and-tag.sh contains hardcoded secret marker {marker}"
        );
    }

    // Credential-shaped assignment with a literal long value. Shell expansions
    // ($VAR / ${VAR}) and placeholders (<...>) are not secrets.
    let keys = [
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "private_key",
        "auth_token",
        "token",
    ];
    for (idx, raw_line) in text.lines().enumerate() {
        let code_part = raw_line.split('#').next().unwrap_or("");
        let lower = code_part.to_ascii_lowercase();
        for key in keys {
            let Some(pos) = lower.find(key) else {
                continue;
            };
            let after_key = &lower[pos + key.len()..];
            let trimmed = after_key.trim_start_matches([' ', '\t', '"', '\'']);
            let Some(rest) = trimmed
                .strip_prefix(':')
                .or_else(|| trimmed.strip_prefix('='))
            else {
                continue;
            };
            let value = rest.trim().trim_matches(['"', '\'']);
            if value.len() >= 12
                && !value.starts_with('$')
                && !value.starts_with('{')
                && !value.starts_with('<')
            {
                panic!(
                    "verify-and-tag.sh line {} looks like a hardcoded credential assignment: {}",
                    idx + 1,
                    raw_line
                );
            }
        }
    }
}

fn assert_script_static_guards(script: &Path) {
    let metadata = fs::metadata(script).expect("scripts/verify-and-tag.sh exists");
    use std::os::unix::fs::PermissionsExt;
    assert!(
        metadata.permissions().mode() & 0o111 != 0,
        "scripts/verify-and-tag.sh must be executable"
    );

    let text = fs::read_to_string(script).expect("read verify-and-tag.sh");
    assert!(
        !text.contains("rm -rf"),
        "verify-and-tag.sh must contain zero recursive forced-delete invocations"
    );
    assert!(
        !text.contains("Co-Authored-By"),
        "verify-and-tag.sh must never emit an AI attribution trailer token"
    );
    assert_no_hardcoded_secrets(&text);

    let syntax = Command::new("bash")
        .arg("-n")
        .arg(script)
        .output()
        .expect("run bash -n");
    assert!(
        syntax.status.success(),
        "bash -n verify-and-tag.sh failed: {}",
        String::from_utf8_lossy(&syntax.stderr)
    );
}

/// Run a git command inside the sandbox repo with the pinned real git.
fn sandbox_git(repo: &Path, args: &[&str]) -> CliResult {
    let out = Command::new(real_git())
        .args(args)
        .current_dir(repo)
        .output()
        .expect("run sandbox git");
    CliResult {
        status: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Create an isolated git repository with one initial commit and a valid
/// docs/chain-ledger.json. Returns the repo path.
fn init_sandbox_repo(base: &Path, name: &str) -> PathBuf {
    let repo = base.join(name);
    fs::create_dir_all(repo.join("docs")).expect("mkdir docs");
    fs::write(
        repo.join("docs/chain-ledger.json"),
        "{\"adr\":\"ADR-015\",\"links\":[]}\n",
    )
    .expect("write fixture ledger");

    let init = sandbox_git(&repo, &["init", "-q"]);
    assert!(init.status, "git init: {}", init.stderr);
    let branch = sandbox_git(&repo, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    assert!(branch.status, "symbolic-ref: {}", branch.stderr);
    let email = sandbox_git(
        &repo,
        &["config", "user.email", "issue43-e2e@example.invalid"],
    );
    assert!(email.status);
    let name_cfg = sandbox_git(&repo, &["config", "user.name", "Issue43 E2E"]);
    assert!(name_cfg.status);
    let add = sandbox_git(&repo, &["add", "."]);
    assert!(add.status, "git add: {}", add.stderr);
    let commit = sandbox_git(
        &repo,
        &[
            "commit",
            "-q",
            "-m",
            "initial sandbox commit for issue 43 gate test",
        ],
    );
    assert!(commit.status, "git commit: {}", commit.stderr);
    repo
}

/// Invoke the real verify-and-tag.sh against a sandbox repo. The pinned git
/// directory is prepended to PATH so the script's own git calls are
/// deterministic.
fn run_verify_gate(script: &Path, repo: &Path, args: &[&str]) -> CliResult {
    let mut cmd = Command::new("bash");
    cmd.arg(script).args(args).arg("--repo-dir").arg(repo);
    let mut path = std::env::var("PATH").unwrap_or_default();
    for dir in [
        "/data00/spawn-toolchain/opt/git-2.52.0/bin",
        "/data00/spawn-toolchain/rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin",
        "/home/tiger/.rustup/toolchains/1.95.0-x86_64-unknown-linux-gnu/bin",
    ] {
        if Path::new(dir).is_dir() {
            path = format!("{dir}:{path}");
        }
    }
    cmd.env("PATH", path);
    let out = cmd.output().expect("run verify-and-tag.sh");
    CliResult {
        status: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn git_tags(repo: &Path) -> String {
    sandbox_git(repo, &["tag", "-l"]).stdout
}

#[test]
fn test_issue43_n252_local_verify_and_tag_gate() {
    let script = verify_and_tag_script();

    // (1) Static script guarantees: present, executable, clean, syntax-valid.
    assert_script_static_guards(&script);

    let scratch = Scratch::new("issue43");
    let base = scratch.path();

    // (2) Isolated temp repository with initial commit + valid ledger.
    let dirty_repo = init_sandbox_repo(base, "dirty-tree");
    let fail_repo = init_sandbox_repo(base, "failing-gate");
    let happy_repo = init_sandbox_repo(base, "happy-path");

    // (3) Fail closed on a dirty tree: untracked file, no --allow-dirty.
    fs::write(dirty_repo.join("untracked.txt"), b"dirty\n").expect("write untracked");
    let dirty = run_verify_gate(
        &script,
        &dirty_repo,
        &[
            "--check-cmd",
            "true",
            "--suite-cmd",
            "echo 'Files=30, Tests=1718, Result: PASS'",
            "--tag",
            "verified/test-dirty",
        ],
    );
    assert!(
        !dirty.status,
        "dirty tree must fail closed:\n{}\n{}",
        dirty.stdout, dirty.stderr
    );
    assert!(
        git_tags(&dirty_repo).trim().is_empty(),
        "no tag may be created on a dirty tree: {}",
        git_tags(&dirty_repo)
    );

    // (4a) Fail closed on a failing V0 gate (--check-cmd false).
    let v0_fail = run_verify_gate(
        &script,
        &fail_repo,
        &[
            "--check-cmd",
            "false",
            "--suite-cmd",
            "echo 'Files=30, Tests=1718, Result: PASS'",
            "--tag",
            "verified/test-fail-v0",
        ],
    );
    assert!(
        !v0_fail.status,
        "failing V0 must exit non-zero:\n{}\n{}",
        v0_fail.stdout, v0_fail.stderr
    );
    assert!(
        git_tags(&fail_repo).trim().is_empty(),
        "no tag may be created after V0 failure: {}",
        git_tags(&fail_repo)
    );

    // (4b) Fail closed on a failing V1 gate (--suite-cmd false).
    let v1_fail = run_verify_gate(
        &script,
        &fail_repo,
        &[
            "--check-cmd",
            "true",
            "--suite-cmd",
            "false",
            "--tag",
            "verified/test-fail-v1",
        ],
    );
    assert!(
        !v1_fail.status,
        "failing V1 must exit non-zero:\n{}\n{}",
        v1_fail.stdout, v1_fail.stderr
    );
    assert!(
        git_tags(&fail_repo).trim().is_empty(),
        "no tag may be created after V1 failure: {}",
        git_tags(&fail_repo)
    );

    // (5) Happy path: real end-to-end annotated tag creation, sub-second via
    // command overrides (no nested cargo build).
    let head = sandbox_git(&happy_repo, &["rev-parse", "HEAD"])
        .stdout
        .trim()
        .to_owned();
    let happy = run_verify_gate(
        &script,
        &happy_repo,
        &[
            "--check-cmd",
            "true",
            "--suite-cmd",
            "echo 'Files=30, Tests=1718, Result: PASS'",
            "--tag",
            "verified/test-e2e",
        ],
    );
    assert!(
        happy.status,
        "happy-path gate must exit 0:\nSTDOUT:\n{}\nSTDERR:\n{}",
        happy.stdout, happy.stderr
    );

    let listed = sandbox_git(&happy_repo, &["tag", "-l", "verified/test-e2e"]);
    assert!(listed.status);
    assert_eq!(
        listed.stdout.trim(),
        "verified/test-e2e",
        "tag must be listed"
    );

    let tag_type = sandbox_git(&happy_repo, &["cat-file", "-t", "verified/test-e2e"]);
    assert!(tag_type.status);
    assert_eq!(
        tag_type.stdout.trim(),
        "tag",
        "must be an annotated tag object"
    );

    let peeled = sandbox_git(&happy_repo, &["rev-parse", "verified/test-e2e^{commit}"]);
    assert!(peeled.status);
    assert_eq!(peeled.stdout.trim(), head, "tag must point at HEAD");

    let annotation = sandbox_git(&happy_repo, &["cat-file", "-p", "verified/test-e2e"]);
    assert!(annotation.status);
    let body = annotation.stdout;
    for needle in ["commit:", "V0:", "V1:", "V2:"] {
        assert!(body.contains(needle), "annotation missing {needle}: {body}");
    }
    assert!(
        body.contains(&format!("commit: {head}")),
        "annotation must record the full HEAD sha: {body}"
    );
    assert!(
        body.contains("Files=30"),
        "annotation must carry the V1 summary: {body}"
    );
    assert!(
        !body.contains("Co-Authored-By"),
        "annotation must contain zero AI trailers: {body}"
    );

    // (6) Re-running on the same HEAD is idempotent and exits 0.
    let again = run_verify_gate(
        &script,
        &happy_repo,
        &[
            "--check-cmd",
            "true",
            "--suite-cmd",
            "echo 'Files=30, Tests=1718, Result: PASS'",
            "--tag",
            "verified/test-e2e",
        ],
    );
    assert!(
        again.status,
        "idempotent re-run must exit 0:\n{}",
        again.stderr
    );

    // (7) A tag that already exists on a different commit is never overwritten.
    fs::write(
        happy_repo.join("docs/chain-ledger.json"),
        "{\"adr\":\"ADR-015\",\"links\":[{\"id\":\"x\"}]}\n",
    )
    .expect("mutate ledger");
    sandbox_git(&happy_repo, &["add", "."]);
    let second = sandbox_git(
        &happy_repo,
        &["commit", "-q", "-m", "second sandbox commit"],
    );
    assert!(second.status, "second commit: {}", second.stderr);
    let conflict = run_verify_gate(
        &script,
        &happy_repo,
        &[
            "--check-cmd",
            "true",
            "--suite-cmd",
            "echo 'Files=30, Tests=1718, Result: PASS'",
            "--tag",
            "verified/test-e2e",
        ],
    );
    assert!(
        !conflict.status,
        "different-commit tag conflict must fail closed"
    );
    let still_old = sandbox_git(&happy_repo, &["rev-parse", "verified/test-e2e^{commit}"]);
    assert_eq!(still_old.stdout.trim(), head, "existing tag must not move");
}

#[test]
fn test_issue43_github_actions_ci_enforcing_unique_verification() {
    let root = repo_root();
    let ci_path = root.join(".github/workflows/ci.yml");
    assert!(
        ci_path.is_file(),
        "GitHub Actions CI workflow must exist at {}",
        ci_path.display()
    );
    let body = fs::read_to_string(&ci_path).expect("read .github/workflows/ci.yml");
    assert!(!body.trim().is_empty(), "ci.yml must not be empty");

    // Least-privilege permissions, triggers, standard ubuntu-latest runners.
    assert!(
        body.contains("permissions:") && body.contains("contents: read"),
        "ci.yml must declare read-only contents permissions"
    );
    assert!(
        body.contains("push:") && body.contains("pull_request:"),
        "ci.yml must trigger on push and pull_request"
    );
    assert!(
        body.contains("runs-on: ubuntu-latest"),
        "ci.yml must run on standard ubuntu-latest runners"
    );

    // Enforces V0 (scripts/check.sh with explicit CARGO_TARGET_DIR) and
    // V1 (scripts/run-git-suite.sh --mode httpd with UPSTREAM.lock cache).
    assert!(
        body.contains("CARGO_TARGET_DIR:") && body.contains("scripts/check.sh"),
        "ci.yml must run V0 via scripts/check.sh with explicit CARGO_TARGET_DIR"
    );
    assert!(
        body.contains("scripts/run-git-suite.sh")
            && body.contains("--mode httpd")
            && body.contains("--git-src-dir")
            && body.contains("--work-dir"),
        "ci.yml must run V1 via scripts/run-git-suite.sh --mode httpd"
    );
    assert!(
        body.contains("actions/cache@") && body.contains("ref/git-testsuite/UPSTREAM.lock"),
        "ci.yml must cache pinned upstream Git helpers keyed on UPSTREAM.lock"
    );

    // Job-level env must never reference `runner.*` (GitHub Actions rejects it before scheduling).
    assert!(
        !body.contains("TMPDIR: ${{ runner."),
        "ci.yml must not reference runner.* context in job-level env"
    );

    // Zero private hostnames, host-local /data00|/data01 paths, or hardcoded secrets.
    for forbidden in [
        "/data00",
        "/data01",
        "n252",
        "gcp-edge",
        "mac24",
        "chenllm.com",
        "ghp_",
        "github_pat_",
        "self-hosted",
    ] {
        assert!(
            !body.contains(forbidden),
            "ci.yml must never hardcode private host/path/secret {forbidden:?}"
        );
    }

    // ADR-018 local verify-and-tag gate remains intact and executable alongside CI.
    assert!(verify_and_tag_script().is_file());

    // Validate YAML parse when PyYAML is available in the host python3 environment.
    let py = Command::new("python3")
        .args([
            "-I",
            "-c",
            r#"
import sys
try:
    import yaml
except ImportError:
    sys.exit(0)
doc = yaml.safe_load(open(sys.argv[1], encoding="utf-8"))
assert isinstance(doc, dict), "workflow must parse as YAML mapping"
assert "jobs" in doc and "v0-check" in doc["jobs"] and "v1-git-httpd-suite" in doc["jobs"]
"#,
            ci_path.to_str().unwrap(),
        ])
        .output()
        .expect("run python3 yaml check");
    assert!(
        py.status.success(),
        "YAML validation failed: {}",
        String::from_utf8_lossy(&py.stderr)
    );
}

// ===========================================================================
// Test 7 — Wave 10 Objective 010: CLI fleet train, peer heal, scan --baseline
// ===========================================================================

fn spawn_strict_local_upstream(scratch: &Scratch) -> (SocketAddr, DaemonGuard, PathBuf, String) {
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let token = "link4-admin-token-0123456789abcdef";
    let tokens = write_admin_tokens(scratch.path(), token);
    let log_file = fs::File::create(scratch.path().join("graftd.log")).expect("log");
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
            "--auth-mode",
            "strict",
            "--maintenance-interval",
            "0",
            "--shadow-interval",
            "0",
        ])
        .env_remove("GRAFT_AUTH_MODE")
        .env_remove("GRAFT_ADMIN_TOKEN")
        .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .expect("spawn graftd");
    let guard = DaemonGuard { child };
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get_status(addr, "/healthz") {
            return (addr, guard, data, token.to_owned());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("graftd did not become healthy on {addr}");
}

fn git_run(dir: &Path, args: &[&str]) -> String {
    let out = sandbox_git(dir, args);
    assert!(out.status, "git {args:?} failed: {}", out.stderr);
    out.stdout.trim().to_owned()
}

fn commit_file(dir: &Path, rel: &str, contents: &str, msg: &str) -> String {
    let full = dir.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&full, contents).unwrap();
    git_run(dir, &["add", rel]);
    git_run(dir, &["commit", "-q", "-m", msg]);
    git_run(dir, &["rev-parse", "HEAD"])
}

fn init_plain_work(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git_run(dir, &["init", "-q"]);
    git_run(dir, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    git_run(dir, &["config", "user.email", "wave10@example.invalid"]);
    git_run(dir, &["config", "user.name", "Wave10 E2E"]);
}

fn clone_and_commit_file(remote: &Path, dir: &Path, rel: &str, contents: &str, msg: &str) {
    git_run(
        remote.parent().unwrap(),
        &[
            "clone",
            "-q",
            remote.to_str().unwrap(),
            dir.to_str().unwrap(),
        ],
    );
    git_run(dir, &["config", "user.email", "wave10@example.invalid"]);
    git_run(dir, &["config", "user.name", "Wave10 E2E"]);
    commit_file(dir, rel, contents, msg);
}

#[test]
fn test_wave10_cli_fleet_train_peer_heal_and_scan_baseline_e2e() {
    let scratch = Scratch::new("wave10-cli");
    let (addr, _guard, data_dir, token) = spawn_strict_local_upstream(&scratch);
    let server = format!("http://{addr}");

    // Seed org-a/alpha with a bare local peer repo and disjoint divergence.
    let peer_a = scratch.path().join("peer-a.git");
    git_run(
        scratch.path(),
        &["init", "--bare", "-q", peer_a.to_str().unwrap()],
    );
    git_run(&peer_a, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let (c_a, body_a) = api(
        addr,
        "POST",
        "/api/v1/repos",
        &token,
        Some(json!({
            "owner": "org-a",
            "name": "alpha",
            "default_branch": "main",
            "mode": "primary",
            "upstream_url": peer_a.to_str().unwrap()
        })),
    );
    assert_eq!(c_a, 201, "create org-a/alpha: {body_a}");
    let url_a = format!("http://{token}@127.0.0.1:{}/org-a/alpha.git", addr.port());
    let graft_a = data_dir.join("dp-repos/org-a/alpha/repo.git");
    let base_a = scratch.path().join("work-a-base");
    init_plain_work(&base_a);
    commit_file(&base_a, "README.md", "base\n", "base readme");
    commit_file(&base_a, "shared.txt", "line1\n", "base shared");
    git_run(&base_a, &["push", &url_a, "main"]);
    git_run(&base_a, &["push", peer_a.to_str().unwrap(), "main"]);

    let loc_a1 = scratch.path().join("work-a-loc1");
    clone_and_commit_file(&graft_a, &loc_a1, "local-only.txt", "L\n", "local A");
    git_run(&loc_a1, &["push", &url_a, "main"]);
    let peer_a1 = scratch.path().join("work-a-peer1");
    clone_and_commit_file(&peer_a, &peer_a1, "peer-only.txt", "P\n", "peer B");
    git_run(&peer_a1, &["push", "origin", "HEAD:refs/heads/main"]);

    let sync_a1 = run_graft(
        &["peer", "sync", "org-a/alpha", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(
        sync_a1.status,
        "peer sync: {}\n{}",
        sync_a1.stderr, sync_a1.stdout
    );
    let sync_a1_v: Value = serde_json::from_str(&sync_a1.stdout).unwrap();
    assert_eq!(sync_a1_v["state"]["kind"], "diverged", "{sync_a1_v}");

    // Seed org-b/beta with a historical fixture secret imported directly into bare ODB.
    let (c_b, body_b) = api(
        addr,
        "POST",
        "/api/v1/repos",
        &token,
        Some(json!({
            "owner": "org-b",
            "name": "beta",
            "default_branch": "main",
            "mode": "primary"
        })),
    );
    assert_eq!(c_b, 201, "create org-b/beta: {body_b}");
    let graft_b = data_dir.join("dp-repos/org-b/beta/repo.git");
    let work_b = scratch.path().join("work-b");
    init_plain_work(&work_b);
    let legacy_tok = format!("{}_{}", "ghp", "Legacy012345678901234567890123456789");
    commit_file(
        &work_b,
        "fixtures/legacy_secret.txt",
        &format!("token={legacy_tok}\n"),
        "historical fixture",
    );
    git_run(
        &graft_b,
        &[
            "fetch",
            work_b.to_str().unwrap(),
            "refs/heads/main:refs/heads/main",
        ],
    );

    // (a) `graft fleet train` without GRAFT_REPO (JSON, table, and --org filter),
    // both from inside the git workspace (default cwd) and outside any git repo.
    let fleet_j = run_graft(&["fleet", "train", "--json"], &server, &token, &[]);
    assert!(
        fleet_j.status,
        "fleet train json: {}\n{}",
        fleet_j.stderr, fleet_j.stdout
    );
    let fv: Value = serde_json::from_str(&fleet_j.stdout).unwrap();
    assert_eq!(fv["total_repos"], 2, "{fv}");
    let fleet_outside = Command::new(graft_bin())
        .args([
            "fleet", "train", "--json", "--server", &server, "--token", &token,
        ])
        .current_dir(scratch.path())
        .env_remove("GRAFT_REPO")
        .env_remove("GRAFT_SERVER")
        .env_remove("GRAFT_TOKEN")
        .output()
        .expect("run graft fleet train outside git");
    assert!(
        fleet_outside.status.success(),
        "fleet train outside git: {}",
        String::from_utf8_lossy(&fleet_outside.stderr)
    );
    let fvo: Value = serde_json::from_slice(&fleet_outside.stdout).unwrap();
    assert_eq!(fvo["total_repos"], 2, "{fvo}");
    assert_eq!(fv["diverged_peers"], 1, "{fv}");
    assert_eq!(fv["unhealthy_peers"], 1, "{fv}");
    assert_eq!(fv["total_open_changes"], 1, "{fv}");
    assert_eq!(fv["total_clean"], 1, "{fv}");
    assert_eq!(fv["total_blocked"], 0, "{fv}");

    let fleet_t = run_graft(&["fleet", "train"], &server, &token, &[]);
    assert!(fleet_t.status, "fleet train table: {}", fleet_t.stderr);
    for needle in ["total_repos=2", "diverged=1", "org-a/alpha", "org-b/beta"] {
        assert!(
            fleet_t.stdout.contains(needle),
            "missing {needle}: {}",
            fleet_t.stdout
        );
    }

    let org_j = run_graft(
        &["fleet", "train", "--org", "org-a", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(org_j.status, "org train json: {}", org_j.stderr);
    let ov: Value = serde_json::from_str(&org_j.stdout).unwrap();
    assert_eq!(ov["org"], "org-a");
    assert_eq!(ov["total_repos"], 1);
    assert_eq!(ov["repos"][0]["repo"], "org-a/alpha");

    let org_t = run_graft(&["fleet", "train", "--org", "org-a"], &server, &token, &[]);
    assert!(
        org_t.status
            && org_t.stdout.contains("org-a/alpha")
            && !org_t.stdout.contains("org-b/beta")
    );

    // (b) `graft peer heal` clean heal + conflict fail-closed (HTTP 409).
    let heal_ok = run_graft(
        &["peer", "heal", "org-a/alpha", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(
        heal_ok.status,
        "peer heal ok: {}\n{}",
        heal_ok.stderr, heal_ok.stdout
    );
    let hv: Value = serde_json::from_str(&heal_ok.stdout).unwrap();
    assert_eq!(hv["repo"], "org-a/alpha");
    assert_eq!(hv["outcome"]["kind"], "healed_synced");
    assert!(hv["change_number"].as_i64().is_some_and(|n| n >= 1));
    assert_eq!(hv["merged_commit_oid"].as_str().map(str::len), Some(40));
    assert_eq!(hv["peer_status"]["state"]["kind"], "synced");

    let post_heal_j = run_graft(
        &["fleet", "train", "--org", "org-a", "--json"],
        &server,
        &token,
        &[],
    );
    let phv: Value = serde_json::from_str(&post_heal_j.stdout).unwrap();
    assert_eq!(phv["diverged_peers"], 0, "{phv}");

    let loc_a2 = scratch.path().join("work-a-loc2");
    clone_and_commit_file(&graft_a, &loc_a2, "shared.txt", "local-edit\n", "local C");
    git_run(&loc_a2, &["push", &url_a, "main"]);
    let peer_a2 = scratch.path().join("work-a-peer2");
    clone_and_commit_file(&peer_a, &peer_a2, "shared.txt", "peer-edit\n", "peer C");
    git_run(&peer_a2, &["push", "origin", "HEAD:refs/heads/main"]);
    let sync_a2 = run_graft(
        &["peer", "sync", "org-a/alpha", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(sync_a2.status);
    let sync_a2_v: Value = serde_json::from_str(&sync_a2.stdout).unwrap();
    assert_eq!(sync_a2_v["state"]["kind"], "diverged", "{sync_a2_v}");

    let heal_cj = run_graft(
        &["peer", "heal", "org-a/alpha", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(!heal_cj.status, "conflict heal json must exit non-zero");
    let hcv: Value = serde_json::from_str(&heal_cj.stdout).unwrap();
    assert_eq!(hcv["outcome"]["kind"], "conflict_manual_required", "{hcv}");
    assert!(
        hcv["conflict_paths"]
            .as_array()
            .is_some_and(|a| a.iter().any(|p| p == "shared.txt")),
        "{hcv}"
    );
    let heal_ct = run_graft(&["peer", "heal", "org-a/alpha"], &server, &token, &[]);
    assert!(
        !heal_ct.status && heal_ct.stdout.contains("shared.txt"),
        "{}",
        heal_ct.stdout
    );

    // (c) `graft scan --write-baseline` -> `--baseline` (0) -> new secret -> `--baseline` (non-0) + truncated.
    let unbaselined = run_graft(
        &["scan", "org-b/beta", "--rev", "main"],
        &server,
        &token,
        &[],
    );
    assert!(!unbaselined.status && unbaselined.stdout.contains("fixtures/legacy_secret.txt"));

    let baseline = scratch.path().join("scan-baseline.json");
    let bp = baseline.to_str().unwrap();
    let wrote = run_graft(
        &[
            "scan",
            "org-b/beta",
            "--rev",
            "main",
            "--write-baseline",
            bp,
        ],
        &server,
        &token,
        &[],
    );
    assert!(
        wrote.status,
        "write-baseline: {}\n{}",
        wrote.stderr, wrote.stdout
    );
    let bdoc: Value = serde_json::from_slice(&fs::read(&baseline).unwrap()).unwrap();
    assert_eq!(bdoc["schema_version"], 1);
    assert_eq!(bdoc["entries"].as_array().unwrap().len(), 1);
    assert_eq!(bdoc["entries"][0]["path"], "fixtures/legacy_secret.txt");
    assert_eq!(bdoc["entries"][0]["rule_id"], "github-pat");

    let diff_clean_j = run_graft(
        &[
            "scan",
            "org-b/beta",
            "--rev",
            "main",
            "--baseline",
            bp,
            "--json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(
        diff_clean_j.status,
        "baseline clean json: {}\n{}",
        diff_clean_j.stderr, diff_clean_j.stdout
    );
    let dcv: Value = serde_json::from_str(&diff_clean_j.stdout).unwrap();
    assert_eq!(dcv["baselined_count"], 1);
    assert_eq!(dcv["new_findings"], json!([]));

    let diff_clean_t = run_graft(
        &["scan", "org-b/beta", "--rev", "main", "--baseline", bp],
        &server,
        &token,
        &[],
    );
    assert!(
        diff_clean_t.status
            && diff_clean_t.stdout.contains("baselined=1")
            && !diff_clean_t.stdout.contains("fixtures/legacy_secret.txt"),
        "{}",
        diff_clean_t.stdout
    );

    let new_tok = format!("{}_{}", "ghp", "NewLeak01234567890123456789012345678");
    commit_file(
        &work_b,
        "src/new_leak.txt",
        &format!("token={new_tok}\n"),
        "introduce new leak",
    );
    git_run(
        &graft_b,
        &[
            "fetch",
            work_b.to_str().unwrap(),
            "refs/heads/main:refs/heads/main",
        ],
    );

    let diff_dirty_j = run_graft(
        &[
            "scan",
            "org-b/beta",
            "--rev",
            "main",
            "--baseline",
            bp,
            "--json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(!diff_dirty_j.status, "new finding must exit non-zero");
    let ddv: Value = serde_json::from_str(&diff_dirty_j.stdout).unwrap();
    assert_eq!(ddv["baselined_count"], 1, "{ddv}");
    assert_eq!(ddv["new_findings"].as_array().unwrap().len(), 1, "{ddv}");
    assert_eq!(ddv["new_findings"][0]["path"], "src/new_leak.txt");

    let diff_dirty_t = run_graft(
        &["scan", "org-b/beta", "--rev", "main", "--baseline", bp],
        &server,
        &token,
        &[],
    );
    assert!(
        !diff_dirty_t.status
            && diff_dirty_t.stdout.contains("src/new_leak.txt")
            && !diff_dirty_t.stdout.contains("fixtures/legacy_secret.txt"),
        "{}",
        diff_dirty_t.stdout
    );

    let trunc_path = scratch.path().join("trunc-baseline.json");
    let trunc_w = run_graft(
        &[
            "scan",
            "org-b/beta",
            "--rev",
            "main",
            "--max-findings",
            "1",
            "--write-baseline",
            trunc_path.to_str().unwrap(),
        ],
        &server,
        &token,
        &[],
    );
    assert!(
        !trunc_w.status && !trunc_path.exists(),
        "truncated write must fail closed"
    );

    let trunc_d = run_graft(
        &[
            "scan",
            "org-b/beta",
            "--rev",
            "main",
            "--max-findings",
            "1",
            "--baseline",
            bp,
        ],
        &server,
        &token,
        &[],
    );
    assert!(
        !trunc_d.status,
        "truncated diff must fail closed: {}",
        trunc_d.stdout
    );

    let missing_b = run_graft(
        &[
            "scan",
            "org-b/beta",
            "--rev",
            "main",
            "--baseline",
            scratch.path().join("missing.json").to_str().unwrap(),
        ],
        &server,
        &token,
        &[],
    );
    assert!(!missing_b.status);
    let corrupt = scratch.path().join("corrupt.json");
    fs::write(&corrupt, "{bad json").unwrap();
    let corrupt_b = run_graft(
        &[
            "scan",
            "org-b/beta",
            "--rev",
            "main",
            "--baseline",
            corrupt.to_str().unwrap(),
        ],
        &server,
        &token,
        &[],
    );
    assert!(!corrupt_b.status);
}

// ===========================================================================
// Test 8 — Wave 11 Objective 014: repo policy flags & doctor fleet health
// ===========================================================================

fn doctor_check<'a>(doc: &'a Value, name: &str) -> &'a Value {
    doc["checks"]
        .as_array()
        .expect("checks array")
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("missing doctor check {name}: {doc}"))
}

#[test]
fn test_wave11_cli_repo_policy_flags_and_doctor_fleet_health_e2e() {
    let scratch = Scratch::new("wave11-cli");
    let (addr, _guard, data_dir, token) = spawn_strict_local_upstream(&scratch);
    let server = format!("http://{addr}");

    let peer = scratch.path().join("peer.git");
    git_run(
        scratch.path(),
        &["init", "--bare", "-q", peer.to_str().unwrap()],
    );
    git_run(&peer, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let (code, created) = api(
        addr,
        "POST",
        "/api/v1/repos",
        &token,
        Some(json!({
            "owner": "acme",
            "name": "policy",
            "default_branch": "main",
            "mode": "primary",
            "upstream_url": peer.to_str().unwrap()
        })),
    );
    assert_eq!(code, 201, "create acme/policy: {created}");

    let url = format!("http://{token}@127.0.0.1:{}/acme/policy.git", addr.port());
    let bare = data_dir.join("dp-repos/acme/policy/repo.git");
    let base = scratch.path().join("work-base");
    init_plain_work(&base);
    commit_file(&base, "README.md", "base\n", "base readme");
    git_run(&base, &["push", &url, "main"]);
    git_run(&base, &["push", peer.to_str().unwrap(), "main"]);

    let sync_ok = run_graft(
        &["peer", "sync", "acme/policy", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(sync_ok.status, "sync ok: {}", sync_ok.stderr);
    let sync_v: Value = serde_json::from_str(&sync_ok.stdout).unwrap();
    assert_eq!(sync_v["state"]["kind"], "synced", "{sync_v}");

    // (a) Update all four policy fields via CLI flags, clear required_checks, revert bundle_access.
    let upd = run_graft(
        &[
            "repo",
            "update",
            "acme/policy",
            "--required-check",
            "ci/unit",
            "--required-check",
            "ci/lint",
            "--bundle-access",
            "public_read",
            "--hide-ref-prefix",
            "refs/heads/artifacts/",
            "--closed-retention-secs",
            "86400",
            "--json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(upd.status, "repo update: {}\n{}", upd.stderr, upd.stdout);
    let upd_v: Value = serde_json::from_str(&upd.stdout).unwrap();
    let (get_code, got_v) = api(addr, "GET", "/api/v1/repos/acme/policy", &token, None);
    assert_eq!(get_code, 200);
    for doc in [&upd_v, &got_v] {
        assert_eq!(doc["required_checks"], json!(["ci/unit", "ci/lint"]));
        assert_eq!(doc["bundle_access"]["kind"], "public_read");
        assert_eq!(doc["hide_ref_prefixes"], json!(["refs/heads/artifacts/"]));
        assert_eq!(doc["closed_change_retention_seconds"], 86400);
    }

    let clr = run_graft(
        &[
            "repo",
            "update",
            "acme/policy",
            "--clear-required-checks",
            "--json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(clr.status, "clear checks: {}\n{}", clr.stderr, clr.stdout);
    let clr_v: Value = serde_json::from_str(&clr.stdout).unwrap();
    let (get_code2, got_v2) = api(addr, "GET", "/api/v1/repos/acme/policy", &token, None);
    assert_eq!(get_code2, 200);
    for doc in [&clr_v, &got_v2] {
        assert!(
            doc.get("required_checks").is_none() || doc["required_checks"] == json!([]),
            "required_checks must be cleared: {doc}"
        );
        assert_eq!(doc["bundle_access"]["kind"], "public_read");
        assert_eq!(doc["hide_ref_prefixes"], json!(["refs/heads/artifacts/"]));
        assert_eq!(doc["closed_change_retention_seconds"], 86400);
    }

    let revert = run_graft(
        &[
            "repo",
            "update",
            "acme/policy",
            "--bundle-access",
            "authenticated_only",
            "--json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(
        revert.status,
        "revert bundle access: {}\n{}",
        revert.stderr, revert.stdout
    );
    let revert_v: Value = serde_json::from_str(&revert.stdout).unwrap();
    assert!(
        revert_v.get("bundle_access").is_none()
            || revert_v["bundle_access"]["kind"] == "authenticated",
        "bundle_access should revert to default: {revert_v}"
    );

    assert!(
        !run_graft(
            &[
                "repo",
                "update",
                "acme/policy",
                "--required-check",
                "ci/unit",
                "--clear-required-checks",
            ],
            &server,
            &token,
            &[],
        )
        .status
    );
    assert!(
        !run_graft(
            &["repo", "update", "acme/policy", "--bundle-access", "bogus"],
            &server,
            &token,
            &[],
        )
        .status
    );

    // (b) Healthy daemon passes doctor with readyz and fleet_peers checks.
    let doc_ok_j = run_graft(&["doctor", "--json"], &server, &token, &[]);
    assert!(
        doc_ok_j.status,
        "healthy doctor json: {}\n{}",
        doc_ok_j.stderr, doc_ok_j.stdout
    );
    let dv: Value = serde_json::from_str(&doc_ok_j.stdout).unwrap();
    assert_eq!(dv["healthy"], true, "{dv}");
    for key in [
        "server",
        "healthy",
        "client_version",
        "client_commit",
        "server_version",
        "server_commit",
        "checks",
    ] {
        assert!(dv.get(key).is_some(), "missing doctor key {key}: {dv}");
    }
    let readyz = doctor_check(&dv, "readyz");
    assert_eq!(readyz["ok"], true, "{readyz}");
    let readyz_d = readyz["detail"].as_str().unwrap_or("");
    for needle in ["repos=1", "store=ok", "data_plane=ok"] {
        assert!(readyz_d.contains(needle), "missing {needle}: {readyz_d}");
    }
    let fleet = doctor_check(&dv, "fleet_peers");
    assert_eq!(fleet["ok"], true, "{fleet}");
    let fleet_d = fleet["detail"].as_str().unwrap_or("");
    for needle in [
        "total_repos=1",
        "unhealthy_peers=0",
        "diverged_peers=0",
        "total_open_changes=0",
    ] {
        assert!(fleet_d.contains(needle), "missing {needle}: {fleet_d}");
    }

    let doc_ok_t = run_graft(&["doctor"], &server, &token, &[]);
    assert!(doc_ok_t.status, "healthy doctor table: {}", doc_ok_t.stderr);
    assert!(
        doc_ok_t.stdout.contains("[PASS] readyz") && doc_ok_t.stdout.contains("[PASS] fleet_peers"),
        "{}",
        doc_ok_t.stdout
    );

    // (c) Diverged peer causes doctor to fail closed with fleet_peers ok == false.
    let loc = scratch.path().join("work-loc");
    clone_and_commit_file(&bare, &loc, "local.txt", "local\n", "local change");
    git_run(&loc, &["push", &url, "main"]);
    let remote_w = scratch.path().join("work-peer");
    clone_and_commit_file(&peer, &remote_w, "peer.txt", "peer\n", "peer change");
    git_run(&remote_w, &["push", "origin", "HEAD:refs/heads/main"]);

    let sync_div = run_graft(
        &["peer", "sync", "acme/policy", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(sync_div.status, "sync div: {}", sync_div.stderr);
    let sync_div_v: Value = serde_json::from_str(&sync_div.stdout).unwrap();
    assert_eq!(sync_div_v["state"]["kind"], "diverged", "{sync_div_v}");

    let doc_bad_j = run_graft(&["doctor", "--json"], &server, &token, &[]);
    assert!(
        !doc_bad_j.status,
        "diverged doctor json must exit non-zero: {}",
        doc_bad_j.stdout
    );
    let dbv: Value = serde_json::from_str(&doc_bad_j.stdout).unwrap();
    assert_eq!(dbv["healthy"], false, "{dbv}");
    assert_eq!(doctor_check(&dbv, "readyz")["ok"], true, "{dbv}");
    let bad_fleet = doctor_check(&dbv, "fleet_peers");
    assert_eq!(bad_fleet["ok"], false, "{bad_fleet}");
    let bad_d = bad_fleet["detail"].as_str().unwrap_or("");
    for needle in [
        "total_repos=1",
        "unhealthy_peers=1",
        "diverged_peers=1",
        "total_open_changes=1",
    ] {
        assert!(bad_d.contains(needle), "missing {needle}: {bad_d}");
    }

    let doc_bad_t = run_graft(&["doctor"], &server, &token, &[]);
    assert!(
        !doc_bad_t.status,
        "diverged doctor table must exit non-zero"
    );
    assert!(
        doc_bad_t.stdout.contains("[FAIL] fleet_peers")
            && doc_bad_t.stdout.contains("diverged_peers=1"),
        "{}",
        doc_bad_t.stdout
    );
}

#[test]
fn test_wave12_cli_repo_get_and_scan_hotspot_policy_e2e() {
    let scratch = Scratch::new("wave12-repo-get");
    let (addr, _guard, _data_dir, token) = spawn_strict(&scratch);
    let server = format!("http://{addr}");

    let (code, created) = api(
        addr,
        "POST",
        "/api/v1/repos",
        &token,
        Some(json!({"owner":"acme","name":"cfgget","default_branch":"main"})),
    );
    assert_eq!(code, 201, "create acme/cfgget: {created}");

    // (a) Set scan_exclude_globs and hotspot_paths via repeatable CLI flags.
    let upd = run_graft(
        &[
            "repo",
            "update",
            "acme/cfgget",
            "--scan-exclude-glob",
            "fixtures/**",
            "--scan-exclude-glob",
            "tests/**",
            "--hotspot-path",
            "docs/api/**",
            "--json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(upd.status, "repo update: {}\n{}", upd.stderr, upd.stdout);
    let upd_v: Value = serde_json::from_str(&upd.stdout).unwrap();
    let (get_code, server_v) = api(addr, "GET", "/api/v1/repos/acme/cfgget", &token, None);
    assert_eq!(get_code, 200);
    for doc in [&upd_v, &server_v] {
        assert_eq!(
            doc["scan_exclude_globs"],
            json!(["fixtures/**", "tests/**"])
        );
        assert_eq!(doc["hotspot_paths"], json!(["docs/api/**"]));
    }

    // (b) `graft repo get` renders the policy table and exact JSON.
    let tbl = run_graft(&["repo", "get", "acme/cfgget"], &server, &token, &[]);
    assert!(tbl.status, "repo get table: {}", tbl.stderr);
    for needle in [
        "repo: acme/cfgget",
        "mode: primary",
        "default_branch: main",
        "bundle_access:",
        "lease_enforcement:",
        "reject_ai_trailer:",
        "closed_change_retention_seconds:",
        "required_checks:",
        "hide_ref_prefixes:",
        "scan_exclude_globs: fixtures/**, tests/**",
        "hotspot_paths: docs/api/**",
    ] {
        assert!(
            tbl.stdout.contains(needle),
            "missing {needle:?}:\n{}",
            tbl.stdout
        );
    }

    let got_json = run_graft(
        &["repo", "get", "acme/cfgget", "--json"],
        &server,
        &token,
        &[],
    );
    assert!(got_json.status, "repo get --json: {}", got_json.stderr);
    let got_v: Value = serde_json::from_str(&got_json.stdout).unwrap();
    assert_eq!(
        got_v["scan_exclude_globs"],
        json!(["fixtures/**", "tests/**"])
    );
    assert_eq!(got_v["hotspot_paths"], json!(["docs/api/**"]));

    // Standard repo resolution via GRAFT_REPO env.
    let via_env = run_graft(
        &["repo", "get", "--json"],
        &server,
        &token,
        &[("GRAFT_REPO", "acme/cfgget")],
    );
    assert!(
        via_env.status,
        "repo get via GRAFT_REPO: {}",
        via_env.stderr
    );
    let env_v: Value = serde_json::from_str(&via_env.stdout).unwrap();
    assert_eq!(env_v["name"], "cfgget");

    // (c) Conflicting set + clear flags fail closed and leave policy untouched.
    for conflict in [
        [
            "--scan-exclude-glob",
            "other/**",
            "--clear-scan-exclude-globs",
        ],
        ["--hotspot-path", "other/**", "--clear-hotspot-paths"],
    ] {
        let mut args = vec!["repo", "update", "acme/cfgget"];
        args.extend(conflict);
        let bad = run_graft(&args, &server, &token, &[]);
        assert!(
            !bad.status,
            "conflicting flags must fail: {args:?}\n{}",
            bad.stdout
        );
    }
    let after_conflict = run_graft(
        &["repo", "get", "acme/cfgget", "--json"],
        &server,
        &token,
        &[],
    );
    let after_v: Value = serde_json::from_str(&after_conflict.stdout).unwrap();
    assert_eq!(
        after_v["scan_exclude_globs"],
        json!(["fixtures/**", "tests/**"])
    );
    assert_eq!(after_v["hotspot_paths"], json!(["docs/api/**"]));

    // Clear both lists cleanly.
    let clr = run_graft(
        &[
            "repo",
            "update",
            "acme/cfgget",
            "--clear-scan-exclude-globs",
            "--clear-hotspot-paths",
            "--json",
        ],
        &server,
        &token,
        &[],
    );
    assert!(clr.status, "clear flags: {}\n{}", clr.stderr, clr.stdout);
    let clr_v: Value = serde_json::from_str(&clr.stdout).unwrap();
    let after_clear = run_graft(
        &["repo", "get", "acme/cfgget", "--json"],
        &server,
        &token,
        &[],
    );
    let cleared_v: Value = serde_json::from_str(&after_clear.stdout).unwrap();
    for doc in [&clr_v, &cleared_v] {
        for key in ["scan_exclude_globs", "hotspot_paths"] {
            assert!(
                doc.get(key).is_none() || doc[key] == json!([]),
                "{key} must be empty after clear: {doc}"
            );
        }
    }
}
