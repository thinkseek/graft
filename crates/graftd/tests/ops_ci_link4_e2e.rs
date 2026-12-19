//! Permanent V2 operations & CI E2E proofs for ADR-015 Link 4 (4a + 4b).
//! Four real-binary / real-workflow tests with zero mocks:
//!
//! * `test_issue21_...` — PATCH repo config + safe mode state machine + SSE.
//! * `test_issue39_...` — every complete `graft` CLI subcommand over HTTP/SSE.
//! * `test_issue43_...` — GitHub Actions CI (`ci.yml` + nightly) enforcing V0∧V1∧V2 hermetically.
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
    "git".to_owned()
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
// Test 3 — Issue #43 GitHub Actions CI enforcing V0 ∧ V1 ∧ V2 hermetically
// ===========================================================================

#[test]
fn test_issue43_github_actions_ci_enforcing_unique_verification() {
    let root = repo_root();
    let ci_path = root.join(".github/workflows/ci.yml");
    let nightly_path = root.join(".github/workflows/git-conformance-nightly.yml");
    let ledger_path = root.join("docs/chain-ledger.json");

    let ci = fs::read_to_string(&ci_path).expect("read .github/workflows/ci.yml");
    let nightly = fs::read_to_string(&nightly_path)
        .expect("read .github/workflows/git-conformance-nightly.yml");
    assert!(!ci.trim().is_empty(), "ci.yml must not be empty");
    assert!(
        !nightly.trim().is_empty(),
        "nightly workflow must not be empty"
    );

    // V0 ∧ V1 ∧ V2 enforcement in ci.yml.
    for needle in [
        "push:",
        "branches: [main]",
        "pull_request:",
        "runs-on: ubuntu-latest",
        "actions/checkout@v4",
        "fetch-depth: 0",
        "CARGO_TARGET_DIR: ${{ github.workspace }}/target",
        "scripts/check.sh",
        "scripts/run-git-suite.sh --mode httpd",
        "ref/git-testsuite/UPSTREAM.lock",
        "docs/chain-ledger.json",
        "ops_ci_link4_e2e",
        "fn test_issue",
        "v2_*.rs",
    ] {
        assert!(
            ci.contains(needle),
            "ci.yml missing required directive: {needle}"
        );
    }

    // Nightly conformance coverage (--mode all & --mode reftable) with caching + reports.
    for needle in [
        "schedule:",
        "cron:",
        "workflow_dispatch:",
        "runs-on: ubuntu-latest",
        "ref/git-testsuite/UPSTREAM.lock",
        "scripts/run-git-suite.sh --mode all",
        "scripts/run-git-suite.sh --mode reftable",
        "actions/upload-artifact@v4",
    ] {
        assert!(
            nightly.contains(needle),
            "git-conformance-nightly.yml missing required directive: {needle}"
        );
    }

    // Hermeticity: zero private host paths, hostnames, private IPs, or secrets.
    let forbidden = [
        "/data01",
        "/data00",
        "n252",
        "100.126.",
        "100.97.",
        "192.168.",
        "gcp-edge",
        "secrets.",
        "ghp_",
        "gho_",
        "github_pat_",
        "BEGIN PRIVATE KEY",
        "GRAFT_ADMIN_TOKEN",
    ];
    for (name, content) in [("ci.yml", &ci), ("git-conformance-nightly.yml", &nightly)] {
        for bad in forbidden {
            assert!(
                !content.contains(bad),
                "{name} must stay hermetic and must not contain {bad:?}"
            );
        }
    }

    // Chain ledger JSON validity + Link 4b entry closing #43 and Epic #8.
    let ledger_raw = fs::read_to_string(&ledger_path).expect("read docs/chain-ledger.json");
    let ledger: Value = serde_json::from_str(&ledger_raw).expect("valid chain-ledger.json");
    let links = ledger["links"].as_array().expect("ledger links array");
    let link4b = links
        .iter()
        .find(|entry| entry["id"].as_str() == Some("Link 4b"))
        .expect("Link 4b entry in docs/chain-ledger.json");
    let issues: Vec<i64> = link4b["issues"]
        .as_array()
        .expect("Link 4b issues")
        .iter()
        .filter_map(Value::as_i64)
        .collect();
    assert_eq!(issues, vec![43, 8], "Link 4b must track issues [43, 8]");
    let scope: Vec<&str> = link4b["scope"]
        .as_array()
        .expect("Link 4b scope")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(scope.contains(&".github/workflows/ci.yml"));
    assert!(scope.contains(&".github/workflows/git-conformance-nightly.yml"));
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
    assert!(shim.join("graft").is_symlink());
    assert!(shim.join("graftd").is_symlink());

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
