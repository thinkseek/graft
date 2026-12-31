//! Mandatory deterministic V2/V3 E2E proofs for Graft Wave 2:
//!
//! * #32 exact `(base_oid, head_oid, policy_hash)` proof gate on LandChange
//!   and Persona status, including policy-hash rotation / stale proofs.
//! * #25 zero-worktree speculative merge-train controller (materialize /
//!   execute / evict / atomic land / re-materialize).
//! * #34 `ModeShadowWriteThrough` quarantine pre-check -> upstream push +
//!   idempotent GitHub PR sync with a local mock REST server.
//!
//! Every test drives the REAL compiled `graftd` binary, the REAL `git` CLI and
//! REAL HTTP endpoints. Only the GitHub side is a local loopback mock.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{BufRead, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn free_addr() -> SocketAddr {
    static CLAIMED: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let claimed = CLAIMED.get_or_init(|| Mutex::new(HashSet::new()));
    let mut guard = claimed.lock().unwrap_or_else(|e| e.into_inner());
    let mut held = Vec::new();
    loop {
        let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let addr = ln.local_addr().expect("local_addr");
        if guard.insert(addr.port()) {
            drop(held);
            return addr;
        }
        held.push(ln);
    }
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graftd-w2-{prefix}-{}-{}",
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
    fn spawn(args: &[&str], addr: SocketAddr, log: &Path) -> Self {
        let log_file = fs::File::create(log).expect("create daemon log");
        let child = Command::new(graftd_bin())
            .args(args)
            .env_remove("GRAFT_AUTH_MODE")
            // Explicit test-harness opt-in for the loopback webhook receiver
            // used by the issue #22 E2E test; production defaults to false.
            .env("GRAFT_ALLOW_LOOPBACK_WEBHOOKS", "1")
            .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        let mut guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(status)) = guard.child.try_wait() {
                let body = fs::read_to_string(log).unwrap_or_default();
                panic!("graftd exited early ({status}) before healthz on {addr}:\n{body}");
            }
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

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

fn api_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    value: Option<&Value>,
) -> (u16, Value) {
    let body = value
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let auth = token.map(bearer);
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
            record("tok-reader", &self.reader, "reader-bot", "read"),
            record("tok-writer", &self.writer, "writer-agent", "write"),
            record("tok-maint", &self.maintainer, "maint-bot", "maintainer"),
            record("tok-admin", &self.admin, "root-admin", "admin"),
        ]);
        let path = dir.join("tokens.json");
        fs::write(&path, serde_json::to_vec_pretty(&tokens).unwrap()).unwrap();
        path
    }
}

fn spawn_strict(scratch: &ScratchDir, tokens: &TokenSet) -> (SocketAddr, DaemonGuard, PathBuf) {
    let addr = free_addr();
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let tokens_file = tokens.write_tokens_file(scratch.path());
    let log = scratch.path().join("graftd.log");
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
    );
    (addr, guard, data_dir)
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
    git_ok(dir, &["config", "user.name", "w2-e2e"]);
    git_ok(dir, &["config", "user.email", "w2@localhost"]);
    dir.to_path_buf()
}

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

fn bare_git(bare: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .arg("--git-dir")
        .arg(bare)
        .args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .expect("run bare git")
}

fn bare_ok(bare: &Path, args: &[&str]) -> String {
    let out = bare_git(bare, args);
    assert!(
        out.status.success(),
        "bare git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn create_repo(addr: SocketAddr, admin: &str, owner: &str, repo: &str, extra: Value) -> Value {
    let mut body =
        json!({"owner": owner, "name": repo, "default_branch": "main", "mode": "primary"});
    if let Some(obj) = body.as_object_mut()
        && let Some(add) = extra.as_object()
    {
        for (k, v) in add {
            obj.insert(k.clone(), v.clone());
        }
    }
    let (code, value) = api_json(addr, "POST", "/api/v1/repos", Some(admin), Some(&body));
    assert_eq!(code, 201, "create repo {owner}/{repo} failed: {value}");
    value
}

fn seed_main(work: &Path, url: &str, file: &str, content: &str) {
    fs::write(work.join("README.md"), "base\n").unwrap();
    fs::write(work.join(file), content).unwrap();
    git_ok(work, &["add", "."]);
    git_ok(work, &["commit", "-m", "initial base"]);
    git_ok(work, &["push", url, "main"]);
}

fn policy_triple(addr: SocketAddr, token: &str, owner: &str, repo: &str) -> (String, String) {
    let (code, v) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/policy"),
        Some(token),
        None,
    );
    assert_eq!(code, 200, "policy endpoint: {v}");
    (
        v["base_oid"].as_str().unwrap_or("").to_string(),
        v["policy"]["policy_hash"]
            .as_str()
            .unwrap_or("")
            .to_string(),
    )
}

#[derive(Debug)]
struct AttArgs<'a> {
    check: &'a str,
    verdict: &'a str,
    base_oid: &'a str,
    head_oid: &'a str,
    policy_hash: &'a str,
    base_also_failed: Option<bool>,
}

fn post_attestation(
    addr: SocketAddr,
    token: &str,
    owner: &str,
    repo: &str,
    a: &AttArgs<'_>,
) -> (u16, Value) {
    let mut body = json!({
        "check_id": a.check,
        "verdict": a.verdict,
        "base_oid": a.base_oid,
        "head_oid": a.head_oid,
        "policy_hash": a.policy_hash,
    });
    if let Some(b) = a.base_also_failed {
        body["base_also_failed"] = json!(b);
    }
    api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/attestations"),
        Some(token),
        Some(&body),
    )
}

// ---------------------------------------------------------------------------
// Mock GitHub REST server (test #34)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct MockPr {
    number: i64,
    title: String,
    body: String,
    head: String,
    base: String,
    html_url: String,
}

#[derive(Default)]
struct MockGhState {
    prs: Mutex<Vec<MockPr>>,
    next_number: Mutex<i64>,
    posts: Mutex<usize>,
    patches: Mutex<usize>,
}

struct MockGithub {
    addr: SocketAddr,
    state: Arc<MockGhState>,
}

impl MockGithub {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("mock github bind");
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(MockGhState::default());
        let state_thread = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let mut reader = std::io::BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    continue;
                }
                let mut headers: HashMap<String, String> = HashMap::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        let k = k.trim().to_ascii_lowercase();
                        let v = v.trim().to_string();
                        if k == "content-length" {
                            content_length = v.parse().unwrap_or(0);
                        }
                        headers.insert(k, v);
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 && reader.read_exact(&mut body).is_err() {
                    continue;
                }
                let parts: Vec<&str> = request_line.split_whitespace().collect();
                let (method, target) = (
                    parts.first().copied().unwrap_or(""),
                    parts.get(1).copied().unwrap_or("/"),
                );
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let query_map: HashMap<String, String> = query
                    .split('&')
                    .filter_map(|kv| {
                        kv.split_once('=')
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                    })
                    .collect();

                let response =
                    handle_mock_route(&state_thread, method, path, &query_map, &body, addr);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        Self { addr, state }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn pr_count(&self) -> usize {
        self.state.prs.lock().unwrap().len()
    }

    fn patch_count(&self) -> usize {
        *self.state.patches.lock().unwrap()
    }
}

fn mock_decode_query(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn http_response(status: u16, body: &[u8]) -> Vec<u8> {
    let reason = match status {
        200 => "OK",
        201 => "Created",
        404 => "Not Found",
        _ => "Status",
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes()
    .into_iter()
    .chain(body.iter().copied())
    .collect()
}

fn pr_json(pr: &MockPr) -> Value {
    json!({
        "number": pr.number,
        "title": pr.title,
        "body": pr.body,
        "head": {"ref": pr.head, "sha": ""},
        "base": {"ref": pr.base, "sha": ""},
        "html_url": pr.html_url,
        "state": "open",
    })
}

fn handle_mock_route(
    state: &Arc<MockGhState>,
    method: &str,
    path: &str,
    query: &HashMap<String, String>,
    body: &[u8],
    addr: SocketAddr,
) -> Vec<u8> {
    // /repos/{owner}/{repo}/pulls[/{number}]
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segs.len() < 4 || segs[0] != "repos" || segs[3] != "pulls" {
        return http_response(404, b"{\"message\":\"not found\"}");
    }
    let _owner = segs[1];
    let _repo = segs[2];

    if method == "GET" && segs.len() == 4 {
        let head = query.get("head").cloned().unwrap_or_default();
        let head_branch = mock_decode_query(
            head.split_once(':')
                .map(|(_, b)| b)
                .unwrap_or(head.as_str()),
        );
        let base = query
            .get("base")
            .map(|raw| mock_decode_query(raw))
            .unwrap_or_default();
        let prs = state.prs.lock().unwrap();
        let matched: Vec<Value> = prs
            .iter()
            .filter(|p| p.head == head_branch && (base.is_empty() || p.base == base))
            .map(pr_json)
            .collect();
        return http_response(200, &serde_json::to_vec(&matched).unwrap());
    }

    if method == "POST" && segs.len() == 4 {
        let incoming: Value = serde_json::from_slice(body).unwrap_or(json!({}));
        let mut nxt = state.next_number.lock().unwrap();
        *nxt += 1;
        let number = *nxt;
        drop(nxt);
        let head = incoming["head"].as_str().unwrap_or("").to_string();
        let base = incoming["base"].as_str().unwrap_or("main").to_string();
        let title = incoming["title"].as_str().unwrap_or("").to_string();
        let pr_body = incoming["body"].as_str().unwrap_or("").to_string();
        let html_url = format!(
            "http://127.0.0.1:{}/nwverse/wt-demo/pull/{number}",
            addr.port()
        );
        let pr = MockPr {
            number,
            title,
            body: pr_body,
            head,
            base,
            html_url: html_url.clone(),
        };
        state.prs.lock().unwrap().push(pr.clone());
        *state.posts.lock().unwrap() += 1;
        return http_response(201, &serde_json::to_vec(&pr_json(&pr)).unwrap());
    }

    if method == "PATCH" && segs.len() == 5 {
        let number: i64 = segs[4].parse().unwrap_or(0);
        let incoming: Value = serde_json::from_slice(body).unwrap_or(json!({}));
        let mut prs = state.prs.lock().unwrap();
        if let Some(pr) = prs.iter_mut().find(|p| p.number == number) {
            if let Some(t) = incoming["title"].as_str() {
                pr.title = t.to_string();
            }
            if let Some(b) = incoming["body"].as_str() {
                pr.body = b.to_string();
            }
            *state.patches.lock().unwrap() += 1;
            return http_response(200, &serde_json::to_vec(&pr_json(pr)).unwrap());
        }
        return http_response(404, b"{\"message\":\"no such pr\"}");
    }

    http_response(404, b"{\"message\":\"route not handled\"}")
}

// ---------------------------------------------------------------------------
// #32
// ---------------------------------------------------------------------------

#[test]
fn test_issue32_enforce_exact_head_policy_hash_attestation_gate() {
    let scratch = ScratchDir::new("i32");
    let tokens = TokenSet {
        reader: "w2-i32-reader-0001".into(),
        writer: "w2-i32-writer-0002".into(),
        maintainer: "w2-i32-maint-0003".into(),
        admin: "w2-i32-admin-0004".into(),
    };
    let (addr, _guard, _data) = spawn_strict(&scratch, &tokens);
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "proof",
        json!({"required_checks": ["unit", "lint"]}),
    );

    let work = init_work(&scratch.path().join("work"));
    let url = auth_url(addr, "nwverse", "proof", &tokens.writer);
    // `.graft/` is protected by the generic default; rotating policy needs a
    // maintainer identity (writer pushes below only touch feature files).
    let maint_url = auth_url(addr, "nwverse", "proof", &tokens.maintainer);
    seed_main(&work, &url, "keep.txt", "keep\n");
    let (base0, hash0) = policy_triple(addr, &tokens.reader, "nwverse", "proof");
    assert_eq!(base0.len(), 40);
    assert_eq!(hash0.len(), 16);

    // PR #1.
    git_ok(&work, &["checkout", "-b", "feat/one"]);
    fs::write(work.join("one.txt"), "one\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "one"]);
    let head1 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", url.as_str(), "feat/one"]);

    // Land without attestations -> 412 missing checks.
    let (code, body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/proof/changes/1/land",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 412, "missing attestations must be 412: {body}");
    let msg = body["error"].as_str().unwrap_or("");
    assert!(msg.contains("unit") && msg.contains("lint"), "{msg}");
    assert!(
        msg.contains(&base0) && msg.contains(&head1) && msg.contains(&hash0),
        "{msg}"
    );

    // unit pass + lint fail(base_also_failed=true) -> 412 naming base flag.
    let (c1, _) = post_attestation(
        addr,
        &tokens.maintainer,
        "nwverse",
        "proof",
        &AttArgs {
            check: "unit",
            verdict: "pass",
            base_oid: &base0,
            head_oid: &head1,
            policy_hash: &hash0,
            base_also_failed: None,
        },
    );
    assert_eq!(c1, 201);
    let (c2, _) = post_attestation(
        addr,
        &tokens.maintainer,
        "nwverse",
        "proof",
        &AttArgs {
            check: "lint",
            verdict: "fail",
            base_oid: &base0,
            head_oid: &head1,
            policy_hash: &hash0,
            base_also_failed: Some(true),
        },
    );
    assert_eq!(c2, 201);
    let (code, body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/proof/changes/1/land",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 412, "failing lint must be 412: {body}");
    let msg = body["error"].as_str().unwrap_or("");
    assert!(
        msg.contains("base_also_failed=true"),
        "must report base flag: {msg}"
    );

    // Persona status reflects failure + reason.
    let (pc, persona) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/nwverse/proof/pulls/1",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(pc, 200);
    assert_eq!(persona["ci_state"], "failed", "{persona}");
    assert!(
        persona["gate_reason"]
            .as_str()
            .unwrap_or("")
            .contains("base_also_failed=true"),
        "{persona}"
    );
    assert_eq!(persona["policy_hash"], hash0);

    // lint now passes -> persona passed and land succeeds.
    let (c3, _) = post_attestation(
        addr,
        &tokens.maintainer,
        "nwverse",
        "proof",
        &AttArgs {
            check: "lint",
            verdict: "pass",
            base_oid: &base0,
            head_oid: &head1,
            policy_hash: &hash0,
            base_also_failed: None,
        },
    );
    assert_eq!(c3, 201);
    let (pc, persona) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/nwverse/proof/pulls/1",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(pc, 200);
    assert_eq!(persona["ci_state"], "passed", "{persona}");
    let (code, body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/proof/changes/1/land",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 200, "all-pass land must succeed: {body}");
    assert_eq!(body["state"], "merged");

    // ---- Second PR attested under hash_1, then policy rotates -----------
    git_ok(&work, &["checkout", "main"]);
    git_ok(&work, &["fetch", url.as_str(), "main"]);
    git_ok(&work, &["merge", "--ff-only", "FETCH_HEAD"]);
    git_ok(&work, &["checkout", "-b", "feat/two"]);
    fs::write(work.join("two.txt"), "two\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "two"]);
    let head2 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", url.as_str(), "feat/two"]);

    let (base1, hash1) = policy_triple(addr, &tokens.reader, "nwverse", "proof");
    assert_eq!(
        hash1, hash0,
        "policy hash stable without policy file change"
    );
    for check in ["unit", "lint"] {
        let (c, _) = post_attestation(
            addr,
            &tokens.maintainer,
            "nwverse",
            "proof",
            &AttArgs {
                check,
                verdict: "pass",
                base_oid: &base1,
                head_oid: &head2,
                policy_hash: &hash1,
                base_also_failed: None,
            },
        );
        assert_eq!(c, 201);
    }

    // Rotate policy on main via a fresh clone.
    let rot_dir = scratch.path().join("rotate-clone");
    let clone_out = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .args(["clone", url.as_str(), rot_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        clone_out.status.success(),
        "clone: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    git_ok(&rot_dir, &["config", "user.name", "w2-rot"]);
    git_ok(&rot_dir, &["config", "user.email", "rot@localhost"]);
    fs::create_dir_all(rot_dir.join(".graft")).unwrap();
    fs::write(
        rot_dir.join(".graft/policy.json"),
        r#"{"privacy_literals":["rotated-policy-marker-7f3"]}"#,
    )
    .unwrap();
    git_ok(&rot_dir, &["add", "."]);
    git_ok(&rot_dir, &["commit", "-m", "rotate policy"]);
    git_ok(&rot_dir, &["push", maint_url.as_str(), "main"]);

    let (base2, hash2) = policy_triple(addr, &tokens.reader, "nwverse", "proof");
    assert_ne!(hash2, hash1, "policy file change must rotate hash");
    assert_ne!(base2, base1);

    // Stale proof (old base/hash) rejected with 412.
    let (code, body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/proof/changes/2/land",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 412, "stale proof must be 412: {body}");
    let msg = body["error"].as_str().unwrap_or("");
    assert!(msg.contains(&hash2), "must name expected new hash: {msg}");

    // Fresh attestations under the rotated triple -> land succeeds.
    for check in ["unit", "lint"] {
        let (c, _) = post_attestation(
            addr,
            &tokens.maintainer,
            "nwverse",
            "proof",
            &AttArgs {
                check,
                verdict: "pass",
                base_oid: &base2,
                head_oid: &head2,
                policy_hash: &hash2,
                base_also_failed: None,
            },
        );
        assert_eq!(c, 201);
    }
    let (code, body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/proof/changes/2/land",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 200, "fresh proof land must succeed: {body}");
}

// ---------------------------------------------------------------------------
// #25
// ---------------------------------------------------------------------------

#[test]
fn test_issue25_speculative_merge_train_execution_controller() {
    let scratch = ScratchDir::new("i25");
    let tokens = TokenSet {
        reader: "w2-i25-reader-0001".into(),
        writer: "w2-i25-writer-0002".into(),
        maintainer: "w2-i25-maint-0003".into(),
        admin: "w2-i25-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "train",
        json!({"required_checks": ["train-ci"]}),
    );
    let work = init_work(&scratch.path().join("work"));
    let url = auth_url(addr, "nwverse", "train", &tokens.writer);
    seed_main(&work, &url, "base.txt", "base\n");
    let (base_oid, policy_hash) = policy_triple(addr, &tokens.reader, "nwverse", "train");

    // Five concurrent PRs via refs/for/main, each adding a distinct file.
    for i in 1..=5u32 {
        git_ok(&work, &["checkout", "main"]);
        git_ok(&work, &["checkout", "-b", &format!("pr{i}")]);
        fs::write(work.join(format!("pr{i}.txt")), format!("pr{i}\n")).unwrap();
        git_ok(&work, &["add", "."]);
        git_ok(&work, &["commit", "-m", &format!("pr{i}")]);
        git_ok(&work, &["push", url.as_str(), "HEAD:refs/for/main"]);
    }

    // Materialize.
    let (code, mat) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/train/train/materialize",
        Some(&tokens.writer),
        None,
    );
    assert_eq!(code, 200, "materialize: {mat}");
    let entries = mat["entries"].as_array().expect("entries");
    let mut slot: HashMap<i64, Value> = HashMap::new();
    for e in entries {
        if e["status"].as_str() == Some("clean") {
            slot.insert(e["change_number"].as_i64().unwrap(), e.clone());
        }
    }
    assert_eq!(slot.len(), 5, "expected 5 clean slots: {mat}");

    let bare = bare_repo(&data_dir, "nwverse", "train");
    for pos in 1..=5i64 {
        let oid = bare_ok(
            &bare,
            &["rev-parse", &format!("refs/graft/train/main/{pos}")],
        );
        assert_eq!(oid.len(), 40, "train ref {pos} missing");
        let typ = bare_ok(&bare, &["cat-file", "-t", &oid]);
        assert_eq!(typ, "commit");
    }

    // Default `git ls-remote` view hides refs/graft/train/*.
    let ls = git_cmd(&scratch.path().join("."), &["ls-remote", url.as_str()]);
    let ls_out = String::from_utf8_lossy(&ls.stdout);
    assert!(
        !ls_out.contains("refs/graft/train"),
        "train refs must be hidden from default view: {ls_out}"
    );

    // Attest slots 1,2 pass; slot 3 fails (not base-related).
    let s1 = slot[&1]["speculative_commit_oid"]
        .as_str()
        .unwrap()
        .to_string();
    let s2 = slot[&2]["speculative_commit_oid"]
        .as_str()
        .unwrap()
        .to_string();
    let s3 = slot[&3]["speculative_commit_oid"]
        .as_str()
        .unwrap()
        .to_string();
    for (head, verdict, baf) in [
        (s1.as_str(), "pass", None),
        (s2.as_str(), "pass", None),
        (s3.as_str(), "fail", Some(false)),
    ] {
        let (c, v) = post_attestation(
            addr,
            &tokens.maintainer,
            "nwverse",
            "train",
            &AttArgs {
                check: "train-ci",
                verdict,
                base_oid: &base_oid,
                head_oid: head,
                policy_hash: &policy_hash,
                base_also_failed: baf,
            },
        );
        assert_eq!(c, 201, "attest {verdict}: {v}");
    }

    // Execute #1: land 1,2; evict 3; re-materialize 4,5.
    let (code, exec) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/train/train/execute",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 200, "execute: {exec}");
    assert_eq!(exec["landed_numbers"], json!([1, 2]), "{exec}");
    assert_eq!(exec["evicted_numbers"], json!([3]), "{exec}");
    let new_base = exec["new_base_oid"].as_str().unwrap().to_string();
    assert_ne!(new_base, base_oid);
    let main_oid = bare_ok(&bare, &["rev-parse", "refs/heads/main"]);
    assert_eq!(main_oid, s2, "main must advance atomically to slot2 commit");
    let main_msg = bare_ok(&bare, &["log", "-1", "--format=%B", &main_oid]);
    assert!(
        !main_msg.contains("graft speculative train slot")
            && main_msg.contains("(#2)")
            && main_msg.contains("Change-Id:"),
        "train-landed commit must use clean land message format: {main_msg}"
    );

    // PR1/PR2 present, PR3 absent from main.
    assert!(
        bare_git(&bare, &["cat-file", "-e", "main:pr1.txt"])
            .status
            .success()
    );
    assert!(
        bare_git(&bare, &["cat-file", "-e", "main:pr2.txt"])
            .status
            .success()
    );
    assert!(
        !bare_git(&bare, &["cat-file", "-e", "main:pr3.txt"])
            .status
            .success()
    );

    // Re-materialized slots for PR4/PR5 are in the report.
    let remat = exec["entries"].as_array().unwrap();
    let mut remat_slot: HashMap<i64, String> = HashMap::new();
    for e in remat {
        if e["status"].as_str() == Some("clean") {
            remat_slot.insert(
                e["change_number"].as_i64().unwrap(),
                e["speculative_commit_oid"].as_str().unwrap().to_string(),
            );
        }
    }
    assert_eq!(remat_slot.len(), 2, "expected re-materialized 4,5: {exec}");
    let s4 = remat_slot[&4].clone();
    let s5 = remat_slot[&5].clone();
    assert_ne!(s4, slot[&4]["speculative_commit_oid"].as_str().unwrap());

    // Trailing refs beyond the new k=2 were pruned: old slot 3/4/5 gone and
    // positions 1/2 now point at the re-materialized commits.
    let refs_after_evict = bare_ok(
        &bare,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/graft/train/main",
        ],
    );
    let mut pos_after: Vec<i64> = refs_after_evict
        .lines()
        .filter_map(|l| l.rsplit('/').next().and_then(|p| p.parse().ok()))
        .collect();
    pos_after.sort();
    assert_eq!(
        pos_after,
        vec![1, 2],
        "only re-materialized slots remain: {pos_after:?}"
    );
    assert_eq!(
        bare_ok(&bare, &["rev-parse", "refs/graft/train/main/1"]),
        s4
    );
    assert_eq!(
        bare_ok(&bare, &["rev-parse", "refs/graft/train/main/2"]),
        s5
    );
    assert!(
        !bare_git(
            &bare,
            &[
                "rev-parse",
                "--verify",
                "--quiet",
                "refs/graft/train/main/3"
            ]
        )
        .status
        .success()
    );

    // PR3 carries the eviction marker at its current head.
    let (gc, c3) = api_json(
        addr,
        "GET",
        "/api/v1/repos/nwverse/train/changes/3",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(gc, 200);
    let c3obj = c3.get("change").cloned().unwrap_or(c3);
    assert_eq!(
        c3obj["train_evicted_head_oid"].as_str().unwrap_or("").len(),
        40
    );
    assert_eq!(c3obj["train_position"].as_i64().unwrap_or(0), 0);
    assert!(
        c3obj["speculative_commit_oid"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    // Pass attestations for re-materialized PR4/PR5 against the new base.
    for head in [&s4, &s5] {
        let (c, v) = post_attestation(
            addr,
            &tokens.maintainer,
            "nwverse",
            "train",
            &AttArgs {
                check: "train-ci",
                verdict: "pass",
                base_oid: &new_base,
                head_oid: head,
                policy_hash: &policy_hash,
                base_also_failed: None,
            },
        );
        assert_eq!(c, 201, "remat pass: {v}");
    }

    // Execute #2: land 4,5.
    let (code, exec2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/train/train/execute",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 200, "execute2: {exec2}");
    assert_eq!(exec2["landed_numbers"], json!([4, 5]), "{exec2}");
    assert!(
        exec2["evicted_numbers"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{exec2}"
    );

    // Final main contains 1,2,4,5 and not 3.
    for i in [1, 2, 4, 5] {
        assert!(
            bare_git(&bare, &["cat-file", "-e", &format!("main:pr{i}.txt")])
                .status
                .success(),
            "pr{i} must be on final main"
        );
    }
    assert!(
        !bare_git(&bare, &["cat-file", "-e", "main:pr3.txt"])
            .status
            .success(),
        "pr3 must be evicted from final main"
    );
    // After the queue fully drains, materialize removes every train slot ref.
    let refs = bare_ok(
        &bare,
        &[
            "for-each-ref",
            "--format=%(refname)",
            "refs/graft/train/main",
        ],
    );
    let positions: Vec<i64> = refs
        .lines()
        .filter_map(|l| l.rsplit('/').next().and_then(|p| p.parse().ok()))
        .collect();
    assert!(
        positions.is_empty(),
        "drained train refs must be removed: {positions:?}"
    );
}

// ---------------------------------------------------------------------------
// #34
// ---------------------------------------------------------------------------

#[test]
fn test_issue34_shadow_write_through_upstream_push_and_pr_sync() {
    let scratch = ScratchDir::new("i34");
    let tokens = TokenSet {
        reader: "w2-i34-reader-0001".into(),
        writer: "w2-i34-writer-0002".into(),
        maintainer: "w2-i34-maint-0003".into(),
        admin: "w2-i34-admin-0004".into(),
    };
    let mock = MockGithub::start();
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);

    // Local bare upstream.
    let upstream = scratch.path().join("upstream.git");
    fs::create_dir_all(&upstream).unwrap();
    let init_up = Command::new("git")
        .args(["init", "--bare", "-b", "main", upstream.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(init_up.status.success());

    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "wt-demo",
        json!({
            "mode": "shadow_write_through",
            "upstream_url": upstream.to_str().unwrap(),
            "github_repo": "nwverse/wt-demo",
            "github_api_base": mock.url(),
        }),
    );
    let graft_bare = bare_repo(&data_dir, "nwverse", "wt-demo");

    // Bootstrap graft main via real git plumbing (fetch into the bare, no
    // receive hook): the SWT guard intentionally forbids HTTP main pushes.
    let seed = init_work(&scratch.path().join("seed"));
    fs::write(seed.join("README.md"), "wt base\n").unwrap();
    fs::write(seed.join("shared.txt"), "shared base\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "base"]);
    let seed_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let fetch = Command::new("git")
        .arg("--git-dir")
        .arg(&graft_bare)
        .args(["fetch", seed.to_str().unwrap(), "main:refs/heads/main"])
        .output()
        .unwrap();
    assert!(
        fetch.status.success(),
        "bootstrap fetch: {}",
        String::from_utf8_lossy(&fetch.stderr)
    );
    assert_eq!(
        bare_ok(&graft_bare, &["rev-parse", "refs/heads/main"]),
        seed_oid
    );

    let url = auth_url(addr, "nwverse", "wt-demo", &tokens.writer);

    // (a) Direct push of a NEW main commit -> rejected; upstream main untouched.
    fs::write(seed.join("README.md"), "wt base\nattempt direct main\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "attempt direct main push"]);
    let main_push = git_stderr(&seed, &["push", url.as_str(), "main"]);
    assert!(
        main_push.contains("shadow_write_through") && main_push.contains("default branch"),
        "direct main push must be hard rejected: {main_push}"
    );
    let upstream_refs = bare_ok(&upstream, &["for-each-ref", "--format=%(refname)"]);
    assert!(
        !upstream_refs.contains("refs/heads/main"),
        "upstream main must not be created"
    );

    // (b) Forbidden secret commit on a feature branch -> quarantine reject,
    //     nothing reaches upstream or mock GitHub.
    let bad = init_work(&scratch.path().join("bad"));
    git_ok(&bad, &["checkout", "-b", "bad/secret"]);
    fs::write(
        bad.join("leak.txt"),
        "token ghp_0123456789abcdef0123456789abcdef\n",
    )
    .unwrap();
    git_ok(&bad, &["add", "."]);
    git_ok(&bad, &["commit", "-m", "add leak"]);
    let bad_head = git_ok(&bad, &["rev-parse", "HEAD"]);
    let bad_err = git_stderr(&bad, &["push", url.as_str(), "bad/secret"]);
    assert!(
        bad_err.contains("REJECT"),
        "quarantine must reject secret: {bad_err}"
    );
    assert!(
        bad_err.contains("github-pat") || bad_err.contains("privacy_violation"),
        "must name the secret rule: {bad_err}"
    );
    assert!(
        !bare_git(&upstream, &["cat-file", "-e", &bad_head])
            .status
            .success(),
        "forbidden object must not reach upstream"
    );
    assert_eq!(mock.pr_count(), 0, "no PR for quarantined push");

    // (c) Create an overlapping open change on shared.txt via API, then push a
    //     compliant feature branch touching shared.txt.
    let (oc, overlap) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/wt-demo/changes",
        Some(&tokens.writer),
        Some(&json!({
            "title": "other shared edit",
            "source_ref": "refs/heads/other/shared",
            "head_oid": "1111111111111111111111111111111111111111",
            "touched_paths": ["shared.txt"],
            "state": "open"
        })),
    );
    assert_eq!(oc, 201, "overlap change: {overlap}");

    let feat = init_work(&scratch.path().join("feat"));
    // Base the feature on the seeded main content.
    fs::write(feat.join("README.md"), "wt base\n").unwrap();
    fs::write(feat.join("shared.txt"), "shared base\n").unwrap();
    git_ok(&feat, &["add", "."]);
    git_ok(&feat, &["commit", "-m", "base"]);
    git_ok(&feat, &["checkout", "-b", "feat/shared"]);
    fs::write(feat.join("shared.txt"), "shared base\nfeature edit\n").unwrap();
    git_ok(&feat, &["add", "."]);
    git_ok(&feat, &["commit", "-m", "feature shared edit"]);
    let feat_head = git_ok(&feat, &["rev-parse", "HEAD"]);
    let push_err = git_stderr(&feat, &["push", url.as_str(), "feat/shared"]);
    assert!(
        !push_err.contains("REJECT"),
        "compliant push must succeed: {push_err}"
    );
    assert!(
        push_err.contains("[graft] RADAR overlap"),
        "radar warning missing: {push_err}"
    );
    assert!(
        push_err.contains("[graft] upstream pushed: feat/shared"),
        "{push_err}"
    );
    assert!(
        push_err.contains("pull/1"),
        "PR URL must be in sideband: {push_err}"
    );

    // Upstream receives the exact branch commit OID.
    let up_oid = bare_ok(&upstream, &["rev-parse", "refs/heads/feat/shared"]);
    assert_eq!(up_oid, feat_head, "upstream branch must equal pushed head");
    assert!(
        bare_git(&upstream, &["cat-file", "-e", &feat_head])
            .status
            .success()
    );

    // Mock GitHub created exactly PR #1.
    assert_eq!(mock.pr_count(), 1);
    let prs = mock.state.prs.lock().unwrap();
    assert_eq!(prs[0].number, 1);
    assert_eq!(prs[0].head, "feat/shared");
    assert_eq!(prs[0].base, "main");
    assert!(prs[0].html_url.contains("/pull/1"));
    drop(prs);

    // (d) Second commit on the same branch -> upstream advances, PR updated
    //     idempotently (PATCH, no duplicate PR).
    fs::write(
        feat.join("shared.txt"),
        "shared base\nfeature edit\nsecond\n",
    )
    .unwrap();
    git_ok(&feat, &["add", "."]);
    git_ok(&feat, &["commit", "-m", "second feature commit"]);
    let feat_head2 = git_ok(&feat, &["rev-parse", "HEAD"]);
    let push_err2 = git_stderr(&feat, &["push", url.as_str(), "feat/shared"]);
    assert!(!push_err2.contains("REJECT"), "{push_err2}");
    assert!(push_err2.contains("pull/1"), "{push_err2}");
    let up_oid2 = bare_ok(&upstream, &["rev-parse", "refs/heads/feat/shared"]);
    assert_eq!(up_oid2, feat_head2);
    assert_ne!(up_oid2, feat_head);
    assert_eq!(mock.pr_count(), 1, "must not create a duplicate PR");
    assert!(mock.patch_count() >= 1, "existing PR must be PATCHed");
}

// ---------------------------------------------------------------------------
// #26 Mechanical conflict auto-resolver (real git subprocesses)
// ---------------------------------------------------------------------------

/// Write `files` (creating parent dirs) into `work`, commit on main and push
/// via the maintainer identity (`.graft/` is a protected path by default).
fn seed_trusted_base(work: &Path, url: &str, files: &[(&str, &str)]) {
    for (rel, content) in files {
        let path = work.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
    }
    git_ok(work, &["add", "."]);
    git_ok(
        work,
        &["commit", "-m", "trusted base with policy and manifests"],
    );
    git_ok(work, &["push", url, "main"]);
}

/// Branch from main, replace one file, commit and push to refs/for/main.
fn push_file_pr(work: &Path, url: &str, n: u32, rel: &str, content: &str) {
    git_ok(work, &["checkout", "main"]);
    git_ok(work, &["checkout", "-b", &format!("pr{n}")]);
    let path = work.join(rel);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    git_ok(work, &["add", "."]);
    git_ok(work, &["commit", "-m", &format!("pr{n}")]);
    git_ok(work, &["push", url, "HEAD:refs/for/main"]);
}

/// Materialize, attest every clean slot, execute, return the exec report.
fn attest_and_execute(
    addr: SocketAddr,
    tokens: &TokenSet,
    owner: &str,
    repo: &str,
    base_oid: &str,
    policy_hash: &str,
) -> Value {
    let (code, mat) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/train/materialize"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(code, 200, "materialize: {mat}");
    for e in mat["entries"].as_array().expect("entries") {
        if e["status"].as_str() == Some("clean")
            && let Some(head) = e["speculative_commit_oid"].as_str()
            && !head.is_empty()
        {
            let (c, v) = post_attestation(
                addr,
                &tokens.maintainer,
                owner,
                repo,
                &AttArgs {
                    check: "train-ci",
                    verdict: "pass",
                    base_oid,
                    head_oid: head,
                    policy_hash,
                    base_also_failed: None,
                },
            );
            assert_eq!(c, 201, "attest pass: {v}");
        }
    }
    let (code, exec) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/train/execute"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(code, 200, "execute: {exec}");
    exec
}

#[test]
fn test_issue26_mechanical_conflict_auto_resolver() {
    let scratch = ScratchDir::new("i26");
    let tokens = TokenSet {
        reader: "w2-i26-reader-0001".into(),
        writer: "w2-i26-writer-0002".into(),
        maintainer: "w2-i26-maint-0003".into(),
        admin: "w2-i26-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "mech",
        json!({"required_checks": ["train-ci"]}),
    );
    let work = init_work(&scratch.path().join("work"));
    let maint_url = auth_url(addr, "nwverse", "mech", &tokens.maintainer);
    let writer_url = auth_url(addr, "nwverse", "mech", &tokens.writer);

    let manifest = "server/internal/archguard/testdata/internal_packages.txt";
    let policy = json!({
        "union_sorted_manifests": [manifest]
    })
    .to_string();
    seed_trusted_base(
        &work,
        &maint_url,
        &[
            (".graft/policy.json", &policy),
            (manifest, "alpha/pkg\n"),
            ("service.go", "package main\n// anchor\n"),
        ],
    );
    let (base_oid, policy_hash) = policy_triple(addr, &tokens.reader, "nwverse", "mech");

    // Six concurrent PRs each add a distinct sorted-list entry.
    for i in 1..=6u32 {
        let content = format!("alpha/pkg\nbeta/pkg{i}\n");
        push_file_pr(&work, &writer_url, i, manifest, &content);
    }
    // Two semantic PRs edit the same source line differently.
    push_file_pr(
        &work,
        &writer_url,
        7,
        "service.go",
        "package main\n// pr7 edit\n",
    );
    push_file_pr(
        &work,
        &writer_url,
        8,
        "service.go",
        "package main\n// pr8 edit\n",
    );

    // Radar classifies declared-manifest overlaps mechanical and the real
    // source conflict semantic via the same trusted-base policy.
    let (rc, radar) = api_json(
        addr,
        "GET",
        "/api/v1/repos/nwverse/mech/radar",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(rc, 200, "radar: {radar}");
    let mut manifest_mech_pairs = 0usize;
    let mut service_semantic = false;
    for p in radar["pair_overlaps"].as_array().expect("pairs") {
        let (a, b) = (
            p["change_a"].as_i64().unwrap_or(0),
            p["change_b"].as_i64().unwrap_or(0),
        );
        let paths: Vec<&str> = p["conflict_paths"]
            .as_array()
            .map(|arr| arr.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        if paths.contains(&manifest) {
            assert_eq!(p["mechanical_only"], true, "manifest pair {a},{b}");
            manifest_mech_pairs += 1;
        }
        if paths.contains(&"service.go") && (a == 7 || b == 7) {
            service_semantic = p["merge_conflict"].as_bool() == Some(true)
                && p["mechanical_only"].as_bool() != Some(true);
        }
    }
    assert!(
        manifest_mech_pairs >= 1,
        "radar must flag manifest overlaps: {radar}"
    );
    assert!(
        service_semantic,
        "service.go pair must be semantic/non-mechanical: {radar}"
    );

    let (code, mat) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/mech/train/materialize",
        Some(&tokens.writer),
        None,
    );
    assert_eq!(code, 200, "materialize: {mat}");
    let entries = mat["entries"].as_array().expect("entries");
    let mut resolved_manifest = 0usize;
    let mut blocked_semantic: Option<&Value> = None;
    for e in entries {
        match e["status"].as_str() {
            Some("clean")
                if e["auto_resolved_paths"]
                    .as_array()
                    .is_some_and(|p| p.iter().any(|x| x.as_str() == Some(manifest))) =>
            {
                resolved_manifest += 1;
                assert_eq!(
                    e["mechanical_only"], true,
                    "resolved slot flagged mechanical"
                );
            }
            Some("blocked") if e["change_number"].as_i64() == Some(8) => {
                blocked_semantic = Some(e);
            }
            _ => {}
        }
    }
    assert!(
        resolved_manifest >= 5,
        "PRs 2..6 must be auto-resolved after chaining: {mat}"
    );
    let blocked = blocked_semantic.expect("semantic PR #8 must be blocked");
    let paths: Vec<&str> = blocked["conflict_paths"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(paths.contains(&"service.go"), "blocked paths: {paths:?}");
    assert_ne!(
        blocked["mechanical_only"],
        json!(true),
        "semantic conflict not mechanical"
    );

    let exec = attest_and_execute(addr, &tokens, "nwverse", "mech", &base_oid, &policy_hash);
    let landed = exec["landed_numbers"].as_array().expect("landed");
    assert!(
        landed.iter().any(|n| n.as_i64() == Some(7)),
        "first semantic PR lands: {exec}"
    );
    assert!(
        !landed.iter().any(|n| n.as_i64() == Some(8)),
        "conflicting semantic PR must not land: {exec}"
    );

    let bare = bare_repo(&data_dir, "nwverse", "mech");
    let final_list = bare_ok(
        &bare,
        &[
            "show",
            "main:server/internal/archguard/testdata/internal_packages.txt",
        ],
    );
    let mut lines: Vec<&str> = final_list.lines().collect();
    lines.sort_unstable();
    assert_eq!(
        lines,
        vec![
            "alpha/pkg",
            "beta/pkg1",
            "beta/pkg2",
            "beta/pkg3",
            "beta/pkg4",
            "beta/pkg5",
            "beta/pkg6"
        ],
        "union-sorted manifest must land: {final_list}"
    );
    let service = bare_ok(&bare, &["show", "main:service.go"]);
    assert!(
        service.contains("pr7 edit"),
        "first service change lands: {service}"
    );
    assert!(
        !service.contains("pr8 edit"),
        "semantic loser stays out: {service}"
    );
}

#[test]
fn test_issue26_mechanical_deletion_not_masked_by_superset() {
    // Verification reproducer: PR1 deletes k=2; PR2 keeps it and adds k=3.
    // The superset subset shortcut used to auto-resolve PR2 and resurrect
    // k=2. The train must block PR2 and must not land it.
    let scratch = ScratchDir::new("i26del");
    let tokens = TokenSet {
        reader: "w2-i26del-reader-0001".into(),
        writer: "w2-i26del-writer-0002".into(),
        maintainer: "w2-i26del-maint-0003".into(),
        admin: "w2-i26del-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        "mechdel",
        json!({"required_checks": ["train-ci"]}),
    );
    let work = init_work(&scratch.path().join("work"));
    let maint_url = auth_url(addr, "nwverse", "mechdel", &tokens.maintainer);
    let writer_url = auth_url(addr, "nwverse", "mechdel", &tokens.writer);

    let manifest = "config/keys.txt";
    let policy = json!({
        "union_sorted_manifests": [manifest]
    })
    .to_string();
    seed_trusted_base(
        &work,
        &maint_url,
        &[(".graft/policy.json", &policy), (manifest, "k=1\nk=2\n")],
    );
    let (base_oid, policy_hash) = policy_triple(addr, &tokens.reader, "nwverse", "mechdel");

    // PR1 deletes the k=2 entry.
    push_file_pr(&work, &writer_url, 1, manifest, "k=1\n");
    // PR2 keeps k=2 and adds k=3 (same key group; subset of the union shape).
    push_file_pr(&work, &writer_url, 2, manifest, "k=1\nk=2\nk=3\n");

    let (code, mat) = api_json(
        addr,
        "POST",
        "/api/v1/repos/nwverse/mechdel/train/materialize",
        Some(&tokens.writer),
        None,
    );
    assert_eq!(code, 200, "materialize: {mat}");
    let entries = mat["entries"].as_array().expect("entries");
    let mut pr1_clean = false;
    let mut pr2_blocked: Option<&Value> = None;
    for e in entries {
        match e["change_number"].as_i64() {
            Some(1) => {
                assert_eq!(e["status"], "clean", "PR1 deletion slot: {e}");
                assert!(
                    e["auto_resolved_paths"]
                        .as_array()
                        .is_none_or(|a| a.is_empty()),
                    "PR1 needs no resolution: {e}"
                );
                pr1_clean = true;
            }
            Some(2) => pr2_blocked = Some(e),
            _ => {}
        }
    }
    assert!(pr1_clean, "PR1 deletion must chain cleanly: {mat}");
    let blocked = pr2_blocked.expect("PR2 entry present");
    assert_eq!(
        blocked["status"], "blocked",
        "deletion-vs-addition must block, never auto-resolve: {mat}"
    );
    let paths: Vec<&str> = blocked["conflict_paths"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    assert!(paths.contains(&manifest), "blocked paths: {paths:?}");
    assert!(
        blocked["auto_resolved_paths"]
            .as_array()
            .is_none_or(|a| a.is_empty()),
        "refused slot must not claim auto-resolution: {blocked}"
    );
    let reason = blocked["reason"].as_str().unwrap_or("");
    assert!(
        reason.contains("divergent modification"),
        "refusal must explain the same-key ambiguity: {reason}"
    );

    let exec = attest_and_execute(addr, &tokens, "nwverse", "mechdel", &base_oid, &policy_hash);
    let landed = exec["landed_numbers"].as_array().expect("landed");
    assert!(
        landed.iter().any(|n| n.as_i64() == Some(1)),
        "PR1 deletion lands: {exec}"
    );
    assert!(
        !landed.iter().any(|n| n.as_i64() == Some(2)),
        "PR2 must not land while blocked: {exec}"
    );

    let bare = bare_repo(&data_dir, "nwverse", "mechdel");
    let final_keys = bare_ok(&bare, &["show", &format!("main:{manifest}")]);
    assert_eq!(
        final_keys, "k=1",
        "deleted k=2 must stay deleted and added k=3 must not land: {final_keys}"
    );
}

struct GenScenario<'a> {
    repo: &'a str,
    action: &'a str,
    file: &'a str,
    base: &'a str,
    pr1: &'a str,
    pr2: &'a str,
    expected: &'a str,
}

fn generated_conflict_scenario(
    addr: SocketAddr,
    tokens: &TokenSet,
    data_dir: &Path,
    scratch: &ScratchDir,
    spec: GenScenario<'_>,
) {
    let GenScenario {
        repo,
        action,
        file,
        base,
        pr1,
        pr2,
        expected,
    } = spec;
    create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        repo,
        json!({"required_checks": ["train-ci"]}),
    );
    let work = init_work(&scratch.path().join(format!("work-{repo}")));
    let maint_url = auth_url(addr, "nwverse", repo, &tokens.maintainer);
    let writer_url = auth_url(addr, "nwverse", repo, &tokens.writer);
    let attrs = "*.pb.go linguist-generated=true\n*.gen.go linguist-generated=true\n";
    let policy = json!({"generated_conflict_policy": action}).to_string();
    seed_trusted_base(
        &work,
        &maint_url,
        &[
            (".gitattributes", attrs),
            (".graft/policy.json", &policy),
            (file, base),
        ],
    );
    let (base_oid, policy_hash) = policy_triple(addr, &tokens.reader, "nwverse", repo);

    push_file_pr(&work, &writer_url, 1, file, pr1);
    push_file_pr(&work, &writer_url, 2, file, pr2);

    let (code, mat) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/train/materialize"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(code, 200, "materialize {repo}: {mat}");
    let mut resolved = false;
    for e in mat["entries"].as_array().expect("entries") {
        assert_eq!(
            e["status"], "clean",
            "{repo} generated slot must resolve: {mat}"
        );
        if e["auto_resolved_paths"]
            .as_array()
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(file)))
        {
            resolved = true;
            assert_eq!(e["mechanical_only"], true);
        }
    }
    assert!(resolved, "{repo}: generated conflict auto-resolved: {mat}");

    let exec = attest_and_execute(addr, tokens, "nwverse", repo, &base_oid, &policy_hash);
    assert_eq!(
        exec["landed_numbers"].as_array().map(|v| v.len()),
        Some(2),
        "{repo}: {exec}"
    );
    let bare = bare_repo(data_dir, "nwverse", repo);
    let got = bare_ok(&bare, &["show", &format!("main:{file}")]);
    assert_eq!(got, expected, "{repo} action={action}: {got}");
}

#[test]
fn test_issue26_generated_conflict_policy_resolution() {
    let scratch = ScratchDir::new("i26g");
    let tokens = TokenSet {
        reader: "w2-i26g-reader-0001".into(),
        writer: "w2-i26g-writer-0002".into(),
        maintainer: "w2-i26g-maint-0003".into(),
        admin: "w2-i26g-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);

    // take-base: the merge-ancestor blob wins for a linguist-generated file.
    generated_conflict_scenario(
        addr,
        &tokens,
        &data_dir,
        &scratch,
        GenScenario {
            repo: "genbase",
            action: "take-base",
            file: "widget.pb.go",
            base: "// base pb\n",
            pr1: "// pb pr1\n",
            pr2: "// pb pr2\n",
            expected: "// base pb",
        },
    );
    // regenerate: the incoming (stage-3) regenerated blob is accepted.
    generated_conflict_scenario(
        addr,
        &tokens,
        &data_dir,
        &scratch,
        GenScenario {
            repo: "genreg",
            action: "regenerate",
            file: "widget.gen.go",
            base: "// base gen\n",
            pr1: "// gen pr1\n",
            pr2: "// gen pr2\n",
            expected: "// gen pr2",
        },
    );
}

#[test]
fn test_issue27_land_modes_and_post_land_mergeability_recomputation() {
    let scratch = ScratchDir::new("i27");
    let tokens = TokenSet {
        reader: "w2-i27-reader-0001".into(),
        writer: "w2-i27-writer-0002".into(),
        maintainer: "w2-i27-maint-0003".into(),
        admin: "w2-i27-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    let repo = "landmodes";
    let _created = create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        repo,
        json!({"default_branch": "main", "mode": "primary"}),
    );

    let remote = auth_url(addr, "nwverse", repo, &tokens.writer);
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i27"]);
    git_ok(&seed, &["config", "user.email", "i27@nwverse.local"]);
    fs::write(seed.join("shared.txt"), "line1=base\n").unwrap();
    fs::write(seed.join("unrelated.txt"), "u=base\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "init"]);
    git_ok(&seed, &["remote", "add", "origin", &remote]);
    git_ok(&seed, &["push", "-u", "origin", "main"]);
    let bare = bare_repo(&data_dir, "nwverse", repo);

    // 1) ff_only on a strictly linear 2-commit branch advances main directly
    //    to head_oid without minting a new commit.
    let w_ff = scratch.path().join("w-ff");
    git_ok(scratch.path(), &["clone", &remote, w_ff.to_str().unwrap()]);
    git_ok(&w_ff, &["config", "user.name", "i27"]);
    git_ok(&w_ff, &["config", "user.email", "i27@nwverse.local"]);
    git_ok(&w_ff, &["checkout", "-b", "feat/ff"]);
    fs::write(w_ff.join("ff1.txt"), "one\n").unwrap();
    git_ok(&w_ff, &["add", "ff1.txt"]);
    git_ok(&w_ff, &["commit", "-m", "ff step 1"]);
    fs::write(w_ff.join("ff2.txt"), "two\n").unwrap();
    git_ok(&w_ff, &["add", "ff2.txt"]);
    git_ok(&w_ff, &["commit", "-m", "ff step 2"]);
    let ff_head = git_ok(&w_ff, &["rev-parse", "HEAD"]);
    git_ok(&w_ff, &["push", "-u", "origin", "feat/ff"]);

    // Reject unknown land mode fail-closed with 400.
    let bad_body = json!({"mode": "bogus_mode"});
    let (bad_code, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/changes/1/land"),
        Some(&tokens.maintainer),
        Some(&bad_body),
    );
    assert_eq!(bad_code, 400, "invalid mode must fail closed with 400");

    let ff_body = json!({"mode": "ff_only"});
    let (ff_code, ff_land) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/changes/1/land"),
        Some(&tokens.maintainer),
        Some(&ff_body),
    );
    assert_eq!(ff_code, 200, "ff_only land failed: {ff_land}");
    assert_eq!(ff_land["merged_commit_oid"], ff_head);
    assert_eq!(bare_ok(&bare, &["rev-parse", "refs/heads/main"]), ff_head);

    // 2) Push three concurrent branches from the same post-FF base:
    //    #2 feat/squash (edits shared.txt)
    //    #3 feat/clean  (edits unrelated.txt)
    //    #4 feat/conflict (edits shared.txt -> conflicts with #2)
    let make_pr = |dir_name: &str, branch: &str, file: &str, content: &str, msg: &str| -> String {
        let dir = scratch.path().join(dir_name);
        git_ok(scratch.path(), &["clone", &remote, dir.to_str().unwrap()]);
        git_ok(&dir, &["config", "user.name", "i27"]);
        git_ok(&dir, &["config", "user.email", "i27@nwverse.local"]);
        git_ok(&dir, &["checkout", "-b", branch]);
        fs::write(dir.join(file), content).unwrap();
        git_ok(&dir, &["add", file]);
        git_ok(&dir, &["commit", "-m", msg]);
        let sha = git_ok(&dir, &["rev-parse", "HEAD"]);
        git_ok(&dir, &["push", "-u", "origin", branch]);
        sha
    };
    let _c2_head = make_pr(
        "w-c2",
        "feat/squash",
        "shared.txt",
        "line1=from-c2\n",
        "c2 shared",
    );
    let c3_head = make_pr(
        "w-c3",
        "feat/clean",
        "unrelated.txt",
        "u=from-c3\n",
        "c3 clean",
    );
    let _c4_head = make_pr(
        "w-c4",
        "feat/conflict",
        "shared.txt",
        "line1=from-c4\n",
        "c4 conflict",
    );

    // Before #2 lands, both #3 and #4 are clean against main.
    let (_, c3_before) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/changes/3"),
        Some(&tokens.reader),
        None,
    );
    let (_, c4_before) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/changes/4"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c3_before["change"]["mergeability"]["kind"], "clean");
    assert_eq!(c4_before["change"]["mergeability"]["kind"], "clean");

    // 3) Land #2 with default squash (omitted body): 1-parent commit on ff_head.
    let (sq_code, sq_land) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/changes/2/land"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(sq_code, 200, "squash land failed: {sq_land}");
    let sq_oid = sq_land["merged_commit_oid"].as_str().unwrap().to_string();
    let sq_line = bare_ok(&bare, &["rev-list", "--parents", "-n", "1", &sq_oid]);
    let sq_parents: Vec<&str> = sq_line.split_whitespace().collect();
    assert_eq!(sq_parents, vec![sq_oid.as_str(), ff_head.as_str()]);

    // 4) Immediately after #2 lands (zero manual radar/simulate calls),
    //    in-flight mergeability of #3 and #4 is recomputed against sq_oid:
    //    #3 remains clean on sq_oid; #4 flips to conflict on shared.txt!
    let (_, c3_after) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/changes/3"),
        Some(&tokens.reader),
        None,
    );
    let (_, c4_after) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/changes/4"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c3_after["change"]["base_oid"], sq_oid);
    assert_eq!(c3_after["change"]["mergeability"]["kind"], "clean");
    assert_eq!(c4_after["change"]["base_oid"], sq_oid);
    assert_eq!(c4_after["change"]["mergeability"]["kind"], "conflict");
    assert_eq!(
        c4_after["change"]["mergeability"]["conflict_paths"],
        json!(["shared.txt"])
    );

    // 5) Attempting ff_only on diverged #3 is rejected with 409 Conflict and
    //    leaves main at sq_oid.
    let (non_ff_code, non_ff_body) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/changes/3/land"),
        Some(&tokens.maintainer),
        Some(&ff_body),
    );
    assert_eq!(non_ff_code, 409, "non-FF must return 409: {non_ff_body}");
    assert_eq!(bare_ok(&bare, &["rev-parse", "refs/heads/main"]), sq_oid);

    // 6) Landing diverged #3 with mode=merge creates a genuine 2-parent merge
    //    commit (parent1=sq_oid, parent2=c3_head) preserving both files.
    let mg_body = json!({"mode": "merge"});
    let (mg_code, mg_land) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/changes/3/land"),
        Some(&tokens.maintainer),
        Some(&mg_body),
    );
    assert_eq!(mg_code, 200, "merge land failed: {mg_land}");
    let mg_oid = mg_land["merged_commit_oid"].as_str().unwrap().to_string();
    let mg_line = bare_ok(&bare, &["rev-list", "--parents", "-n", "1", &mg_oid]);
    let mg_parents: Vec<&str> = mg_line.split_whitespace().collect();
    assert_eq!(
        mg_parents,
        vec![mg_oid.as_str(), sq_oid.as_str(), c3_head.as_str()],
        "merge mode must create a genuine 2-parent commit"
    );
    assert_eq!(
        bare_ok(&bare, &["show", "main:shared.txt"]),
        "line1=from-c2"
    );
    assert_eq!(bare_ok(&bare, &["show", "main:unrelated.txt"]), "u=from-c3");
}

#[test]
fn test_issue20_pr_patch_merge_files_commits() {
    let scratch = ScratchDir::new("i20");
    let tokens = TokenSet {
        reader: "w2-i20-reader-0001".into(),
        writer: "w2-i20-writer-0002".into(),
        maintainer: "w2-i20-maint-0003".into(),
        admin: "w2-i20-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    let repo = "prrest";
    let _ = create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        repo,
        json!({"default_branch": "main", "mode": "primary"}),
    );

    let remote = auth_url(addr, "nwverse", repo, &tokens.writer);
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i20"]);
    git_ok(&seed, &["config", "user.email", "i20@nwverse.local"]);
    fs::write(seed.join("keep.txt"), "v1\n").unwrap();
    fs::write(seed.join("drop.txt"), "bye\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "base commit"]);
    git_ok(&seed, &["remote", "add", "origin", &remote]);
    git_ok(&seed, &["push", "-u", "origin", "main"]);
    let bare = bare_repo(&data_dir, "nwverse", repo);

    // Push a 2-commit PR adding added.txt, modifying keep.txt, removing drop.txt.
    let w = scratch.path().join("w-pr");
    git_ok(scratch.path(), &["clone", &remote, w.to_str().unwrap()]);
    git_ok(&w, &["config", "user.name", "i20"]);
    git_ok(&w, &["config", "user.email", "i20@nwverse.local"]);
    git_ok(&w, &["checkout", "-b", "feat/pr20"]);
    fs::write(w.join("added.txt"), "new\n").unwrap();
    fs::write(w.join("keep.txt"), "v2\n").unwrap();
    git_ok(&w, &["add", "added.txt", "keep.txt"]);
    git_ok(&w, &["commit", "-m", "pr commit one"]);
    fs::remove_file(w.join("drop.txt")).unwrap();
    git_ok(&w, &["add", "-A"]);
    git_ok(&w, &["commit", "-m", "pr commit two"]);
    let pr_head = git_ok(&w, &["rev-parse", "HEAD"]);
    git_ok(&w, &["push", "-u", "origin", "feat/pr20"]);

    // 1) GET /pulls/1/files returns exact added/modified/removed breakdown.
    let (fc, fbody) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/files"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(fc, 200, "GET /files: {fbody}");
    let files = fbody["files"].as_array().unwrap();
    assert!(files.contains(&json!({"filename": "added.txt", "status": "added"})));
    assert!(files.contains(&json!({"filename": "keep.txt", "status": "modified"})));
    assert!(files.contains(&json!({"filename": "drop.txt", "status": "removed"})));

    // 2) GET /pulls/1/commits returns ONLY the 2 PR commits (excluding base).
    let (cc, cbody) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/commits"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(cc, 200, "GET /commits: {cbody}");
    let commits = cbody["commits"].as_array().unwrap();
    assert_eq!(commits.len(), 2, "must exclude base commit: {cbody}");
    assert_eq!(commits[0]["subject"], "pr commit two");
    assert_eq!(commits[1]["subject"], "pr commit one");

    // 3) PATCH /pulls/1 updates title, draft, and state (close then reopen).
    let patch1 = json!({"title": "Refined PR #20", "draft": true, "state": "closed"});
    let (pc1, pbody1) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1"),
        Some(&tokens.writer),
        Some(&patch1),
    );
    assert_eq!(pc1, 200, "PATCH close: {pbody1}");
    assert_eq!(pbody1["title"], "Refined PR #20");
    assert_eq!(pbody1["draft"], true);
    assert_eq!(pbody1["state"], "closed");

    let patch2 = json!({"draft": false, "state": "open"});
    let (pc2, pbody2) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1"),
        Some(&tokens.writer),
        Some(&patch2),
    );
    assert_eq!(pc2, 200, "PATCH reopen: {pbody2}");
    assert!(!pbody2["draft"].as_bool().unwrap_or(false));
    assert_eq!(pbody2["state"], "open");

    // 3b) PATCH target_branch validates branch existence and recomputes base_oid/files/commits.
    let ghost_patch = json!({"target_branch": "ghost-branch"});
    let (gc, _) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1"),
        Some(&tokens.writer),
        Some(&ghost_patch),
    );
    assert_eq!(gc, 400, "nonexistent target_branch must be rejected");

    // Push a `dev` branch pointing at `pr_head` so diff/commits against `dev` must become empty.
    git_ok(&w, &["push", "origin", "feat/pr20:refs/heads/dev"]);
    let to_dev = json!({"target_branch": "dev"});
    let (dc, dbody) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1"),
        Some(&tokens.writer),
        Some(&to_dev),
    );
    assert_eq!(dc, 200, "retarget to dev: {dbody}");
    assert_eq!(dbody["target_branch"], "dev");
    assert_eq!(dbody["base_oid"], pr_head);
    assert_eq!(dbody["mergeability"]["base_oid"], pr_head);

    let (fc_dev, fbody_dev) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/files"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(fc_dev, 200, "GET /files after retarget dev: {fbody_dev}");
    assert_eq!(fbody_dev["files"].as_array().unwrap().len(), 0);

    let (cc_dev, cbody_dev) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/commits"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(cc_dev, 200, "GET /commits after retarget dev: {cbody_dev}");
    assert_eq!(cbody_dev["commits"].as_array().unwrap().len(), 0);

    // Retarget back to main and verify files/commits recompute cleanly.
    let to_main = json!({"target_branch": "main"});
    let (rc, rbody) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1"),
        Some(&tokens.writer),
        Some(&to_main),
    );
    assert_eq!(rc, 200, "retarget back to main: {rbody}");
    assert_eq!(rbody["target_branch"], "main");
    assert_ne!(rbody["base_oid"], pr_head);
    let (fc_main, fbody_main) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/files"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(fc_main, 200);
    assert_eq!(fbody_main["files"].as_array().unwrap().len(), 3);
    let (cc_main, cbody_main) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/commits"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(cc_main, 200);
    assert_eq!(cbody_main["commits"].as_array().unwrap().len(), 2);

    // 4) PUT /pulls/1/merge enforces Maintainer RBAC (Writer -> 403).
    let merge_req = json!({"merge_method": "merge"});
    let (w_code, _) = api_json(
        addr,
        "PUT",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/merge"),
        Some(&tokens.writer),
        Some(&merge_req),
    );
    assert_eq!(w_code, 403, "PUT /merge must require Maintainer");

    // 5) Maintainer PUT /pulls/1/merge with merge_method=merge creates 2-parent merge.
    let (mc, mbody) = api_json(
        addr,
        "PUT",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/merge"),
        Some(&tokens.maintainer),
        Some(&merge_req),
    );
    assert_eq!(mc, 200, "PUT /merge: {mbody}");
    assert_eq!(mbody["merged"], true);
    let sha = mbody["sha"].as_str().unwrap();
    let parents_line = bare_ok(&bare, &["rev-list", "--parents", "-n", "1", sha]);
    let parents: Vec<&str> = parents_line.split_whitespace().collect();
    assert_eq!(parents.len(), 3, "2-parent merge commit expected");
    assert_eq!(parents[2], pr_head);

    // 6) PATCH state on an already merged PR is rejected with 409 Conflict.
    let close_merged = json!({"state": "closed"});
    let (cm_code, _) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1"),
        Some(&tokens.writer),
        Some(&close_merged),
    );
    assert_eq!(cm_code, 409, "cannot close already merged PR");
}

#[test]
fn test_issue23_check_runs_patch_pagination_and_combined_status() {
    let scratch = ScratchDir::new("i23");
    let tokens = TokenSet {
        reader: "w2-i23-reader-0001".into(),
        writer: "w2-i23-writer-0002".into(),
        maintainer: "w2-i23-maint-0003".into(),
        admin: "w2-i23-admin-0004".into(),
    };
    let (addr, _guard, _data_dir) = spawn_strict(&scratch, &tokens);
    let repo = "chk23";
    let _ = create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        repo,
        json!({"default_branch": "main", "mode": "primary"}),
    );

    let remote = auth_url(addr, "nwverse", repo, &tokens.writer);
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i23"]);
    git_ok(&seed, &["config", "user.email", "i23@nwverse.local"]);
    fs::write(seed.join("README.md"), "chk23\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "initial commit"]);
    let main_sha = git_ok(&seed, &["rev-parse", "HEAD"]);
    git_ok(&seed, &["remote", "add", "origin", &remote]);
    git_ok(&seed, &["push", "-u", "origin", "main"]);

    // 1) Empty commit combined status resolves ref name `main` -> pending (0 statuses).
    let (s0_code, s0) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/status"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(s0_code, 200, "empty status: {s0}");
    assert_eq!(s0["state"], "pending");
    assert_eq!(s0["sha"], main_sha);
    assert_eq!(s0["total_count"], 0);

    // Nonexistent ref -> 404.
    let (nf_code, _) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/nonexistent-ref/status"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(nf_code, 404);

    // 2) Create 3 check-runs: build=pass, lint=pass, test=pending.
    let mut ids = HashMap::new();
    for (name, verdict) in [("build", "pass"), ("lint", "pass"), ("test", "pending")] {
        let body = json!({
            "check_id": name,
            "verdict": verdict,
            "summary": format!("{name} initial {verdict}"),
        });
        let (c, resp) = api_json(
            addr,
            "POST",
            &format!("/api/v1/repos/nwverse/{repo}/commits/{main_sha}/check-runs"),
            Some(&tokens.maintainer),
            Some(&body),
        );
        assert_eq!(c, 201, "create {name}: {resp}");
        ids.insert(name, resp["id"].as_str().unwrap().to_string());
    }

    // Combined status with pending check -> pending, total_count=3.
    let (s1_code, s1) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/status"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(s1_code, 200);
    assert_eq!(s1["state"], "pending");
    assert_eq!(s1["total_count"], 3);

    // 3) Pagination & check_name filter on GET /commits/{ref}/check-runs.
    let (p1_code, p1) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/check-runs?per_page=2&page=1"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(p1_code, 200, "page1: {p1}");
    assert_eq!(p1["total_count"], 3);
    assert_eq!(p1["check_runs"].as_array().unwrap().len(), 2);

    let (p2_code, p2) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/check-runs?per_page=2&page=2"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(p2_code, 200, "page2: {p2}");
    assert_eq!(p2["total_count"], 3);
    assert_eq!(p2["check_runs"].as_array().unwrap().len(), 1);

    let (f_code, fbody) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/{main_sha}/check-runs?check_name=lint"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(f_code, 200);
    assert_eq!(fbody["total_count"], 1);
    assert_eq!(fbody["check_runs"][0]["check_id"], "lint");

    // 4) PATCH /check-runs/{id}: Reader -> 403, invalid verdict -> 400, unknown id -> 404.
    let test_id = &ids["test"];
    let fail_patch =
        json!({"conclusion": "failure", "summary": "2 assertions failed", "duration_ms": 420});
    let (r_code, _) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/check-runs/{test_id}"),
        Some(&tokens.reader),
        Some(&fail_patch),
    );
    assert_eq!(r_code, 403, "Reader cannot PATCH check-run");

    let bad_patch = json!({"verdict": "definitely_invalid"});
    let (b_code, _) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/check-runs/{test_id}"),
        Some(&tokens.maintainer),
        Some(&bad_patch),
    );
    assert_eq!(b_code, 400);

    let (m_code, _) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/check-runs/att-doesnotexist"),
        Some(&tokens.maintainer),
        Some(&fail_patch),
    );
    assert_eq!(m_code, 404);

    // Writer PATCH pending -> fail => combined status becomes "failure".
    let (u1_code, u1) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/check-runs/{test_id}"),
        Some(&tokens.maintainer),
        Some(&fail_patch),
    );
    assert_eq!(u1_code, 200, "PATCH fail: {u1}");
    assert_eq!(u1["verdict"], "fail");
    assert_eq!(u1["summary"], "2 assertions failed");
    assert_eq!(u1["duration_ms"], 420);

    let (s2_code, s2) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/{main_sha}/status"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(s2_code, 200);
    assert_eq!(s2["state"], "failure");

    // 5) Writer PATCH via /commits/{ref}/check-runs/{id} fail -> success => combined status "success".
    let pass_patch = json!({"conclusion": "success", "summary": "all tests green"});
    let (u2_code, u2) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/check-runs/{test_id}"),
        Some(&tokens.maintainer),
        Some(&pass_patch),
    );
    assert_eq!(u2_code, 200, "PATCH pass: {u2}");
    assert_eq!(u2["verdict"], "pass");
    assert_eq!(u2["summary"], "all tests green");

    let (s3_code, s3) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/status"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(s3_code, 200);
    assert_eq!(s3["state"], "success");
    assert_eq!(s3["total_count"], 3);

    // 6) POST /commits/{ref}/check-runs resolves branch ref & lowercases uppercase hex; missing ref -> 404.
    let (bad_post_code, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/commits/no-such-ref/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({"check_id": "ghost", "verdict": "pass"})),
    );
    assert_eq!(bad_post_code, 404);

    let upper_sha = main_sha.to_ascii_uppercase();
    let (up_code, up_resp) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/commits/{upper_sha}/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({"check_id": "sec", "verdict": "pass"})),
    );
    assert_eq!(up_code, 201, "POST uppercase sha: {up_resp}");
    assert_eq!(up_resp["head_oid"], main_sha);

    // Older passing run vs newer failing run for check `unit`: patching older run must NOT resurrect it.
    let (u_old_code, u_old) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({"check_id": "unit", "verdict": "pass", "summary": "v1 pass"})),
    );
    assert_eq!(u_old_code, 201, "POST branch ref: {u_old}");
    assert_eq!(u_old["head_oid"], main_sha);
    let old_unit_id = u_old["id"].as_str().unwrap().to_string();

    std::thread::sleep(Duration::from_millis(5));
    let (u_new_code, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({"check_id": "unit", "verdict": "fail", "summary": "v2 fail"})),
    );
    assert_eq!(u_new_code, 201);

    // Patching historical passing run must keep newer failing run authoritative.
    let (hist_code, _) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/nwverse/{repo}/check-runs/{old_unit_id}"),
        Some(&tokens.maintainer),
        Some(&json!({"summary": "edited historical note"})),
    );
    assert_eq!(hist_code, 200);
    let (s4_code, s4) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/commits/main/status"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(s4_code, 200);
    assert_eq!(
        s4["state"], "failure",
        "patching older passing run must not override newer fail: {s4}"
    );
}

#[test]
fn test_issue22_sse_last_event_id_filter_and_hmac_webhook_delivery() {
    let scratch = ScratchDir::new("i22");
    let tokens = TokenSet {
        reader: "w2-i22-reader-0001".into(),
        writer: "w2-i22-writer-0002".into(),
        maintainer: "w2-i22-maint-0003".into(),
        admin: "w2-i22-admin-0004".into(),
    };
    let (addr, _guard, _data_dir) = spawn_strict(&scratch, &tokens);
    let repo = "ev22";
    let _ = create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        repo,
        json!({"default_branch": "main", "mode": "primary"}),
    );

    // Local loopback HTTP webhook receiver capturing headers + raw body.
    let hook_ln = TcpListener::bind("127.0.0.1:0").expect("bind webhook receiver");
    let hook_addr = hook_ln.local_addr().unwrap();
    type CapturedDelivery = (HashMap<String, String>, Vec<u8>);
    let received: Arc<Mutex<Vec<CapturedDelivery>>> = Arc::new(Mutex::new(Vec::new()));
    let received_bg = Arc::clone(&received);
    let _rx_thread = std::thread::spawn(move || {
        for stream in hook_ln.incoming().flatten() {
            let mut reader = std::io::BufReader::new(stream);
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).is_err() {
                continue;
            }
            let mut hdrs = HashMap::new();
            let mut content_len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    let lk = k.trim().to_ascii_lowercase();
                    let lv = v.trim().to_string();
                    if lk == "content-length" {
                        content_len = lv.parse().unwrap_or(0);
                    }
                    hdrs.insert(lk, lv);
                }
            }
            let mut body = vec![0u8; content_len];
            if content_len > 0 && reader.read_exact(&mut body).is_err() {
                continue;
            }
            let mut s = reader.into_inner();
            let _ =
                s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
            let _ = s.flush();
            received_bg.lock().unwrap().push((hdrs, body));
        }
    });

    // 1) RBAC: Writer POST /webhooks -> 403, Reader GET /webhooks -> 403.
    let hook_secret = "whsec-issue22-secret";
    let hook_body = json!({
        "url": format!("http://{hook_addr}/hook"),
        "events": ["attestation.recorded"],
        "secret": hook_secret,
    });
    let (w_code, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/webhooks"),
        Some(&tokens.writer),
        Some(&hook_body),
    );
    assert_eq!(w_code, 403, "Writer must not create webhook");
    let (r_code, _) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/webhooks"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(r_code, 403, "Reader must not list webhooks");

    // 2) Maintainer creates webhook -> 201, secret redacted.
    let (c_code, created) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/webhooks"),
        Some(&tokens.maintainer),
        Some(&hook_body),
    );
    assert_eq!(c_code, 201, "create webhook: {created}");
    assert_eq!(created["has_secret"], true);
    assert!(!created.to_string().contains(hook_secret));
    let hook_id = created["id"].as_str().unwrap().to_string();

    let (l_code, listed) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/hooks"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(l_code, 200);
    assert_eq!(listed.as_array().unwrap().len(), 1);
    assert!(!listed.to_string().contains(hook_secret));

    // 3) Emit a non-matching event (lease.acquired) + matching event (attestation.recorded).
    let (lc, lbody) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/leases"),
        Some(&tokens.writer),
        Some(&json!({"scope_kind": "path_prefix", "scope_value": "src/", "ttl_seconds": 60})),
    );
    assert_eq!(lc, 201, "acquire lease: {lbody}");

    let sha = "a".repeat(40);
    let (ac1, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/commits/{sha}/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({"check_id": "ci-1", "verdict": "pass", "summary": "first"})),
    );
    assert_eq!(ac1, 201);

    // Wait up to 3s for async HMAC webhook delivery.
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && received.lock().unwrap().is_empty() {
        std::thread::sleep(Duration::from_millis(25));
    }
    let deliveries = received.lock().unwrap().clone();
    assert_eq!(
        deliveries.len(),
        1,
        "only matching attestation.recorded must be delivered: {deliveries:?}"
    );
    let (ref hdrs, ref raw_body) = deliveries[0];
    assert_eq!(
        hdrs.get("x-graft-event").map(String::as_str),
        Some("attestation.recorded")
    );
    assert!(hdrs.contains_key("x-graft-delivery"));
    let expected_sig = format!(
        "sha256={}",
        graft_cp::webhook::hmac_sha256_hex(hook_secret.as_bytes(), raw_body)
    );
    assert_eq!(
        hdrs.get("x-hub-signature-256").map(String::as_str),
        Some(expected_sig.as_str())
    );
    assert_eq!(
        hdrs.get("x-graft-signature-256").map(String::as_str),
        Some(expected_sig.as_str())
    );

    // 4) SSE with Last-Event-ID: 0 and ?types=attestation.recorded skips lease.acquired.
    let read_one_sse_event = |last_id: &str| -> (i64, String, Value) {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let req = format!(
            "GET /api/v1/repos/nwverse/{repo}/events?types=attestation.recorded HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nLast-Event-ID: {last_id}\r\nConnection: close\r\n\r\n",
            tokens.reader
        );
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut br = std::io::BufReader::new(s);
        let mut id = 0i64;
        let mut ev_name = String::new();
        loop {
            let mut line = String::new();
            let n = br.read_line(&mut line).expect("read sse line");
            assert!(n > 0, "unexpected EOF waiting for SSE event");
            let t = line.trim();
            if let Some(v) = t.strip_prefix("id:") {
                id = v.trim().parse().unwrap();
            } else if let Some(v) = t.strip_prefix("event:") {
                ev_name = v.trim().to_string();
            } else if let Some(v) = t.strip_prefix("data:") {
                let payload: Value = serde_json::from_str(v.trim()).unwrap();
                return (id, ev_name, payload);
            }
        }
    };

    let (seq1, ev1, payload1) = read_one_sse_event("0");
    assert_eq!(ev1, "attestation.recorded");
    assert!(seq1 > 0);
    assert_eq!(payload1["data"]["check_id"], "ci-1");

    // 5) Second attestation + reconnect with Last-Event-ID: seq1 yields ONLY the new event.
    let (ac2, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/commits/{sha}/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({"check_id": "ci-2", "verdict": "pass", "summary": "second"})),
    );
    assert_eq!(ac2, 201);
    let (seq2, ev2, payload2) = read_one_sse_event(&seq1.to_string());
    assert_eq!(ev2, "attestation.recorded");
    assert!(seq2 > seq1);
    assert_eq!(payload2["data"]["check_id"], "ci-2");

    // 6) Delete webhook -> 200; deleting again -> 404.
    let (d1, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/nwverse/{repo}/webhooks/{hook_id}"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(d1, 200);
    let (d2, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/nwverse/{repo}/webhooks/{hook_id}"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(d2, 404);
}

#[test]
fn test_issue20_pr_reviews_and_comments() {
    let scratch = ScratchDir::new("i20rc");
    let tokens = TokenSet {
        reader: "w2-i20rc-reader-0001".into(),
        writer: "w2-i20rc-writer-0002".into(),
        maintainer: "w2-i20rc-maint-0003".into(),
        admin: "w2-i20rc-admin-0004".into(),
    };
    let (addr, _guard, _data_dir) = spawn_strict(&scratch, &tokens);
    let repo = "prrc";
    let _ = create_repo(
        addr,
        &tokens.admin,
        "nwverse",
        repo,
        json!({"default_branch": "main", "mode": "primary"}),
    );

    let remote = auth_url(addr, "nwverse", repo, &tokens.writer);
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i20rc"]);
    git_ok(&seed, &["config", "user.email", "i20rc@nwverse.local"]);
    fs::write(seed.join("app.rs"), "fn main() {}\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "base"]);
    git_ok(&seed, &["remote", "add", "origin", &remote]);
    git_ok(&seed, &["push", "-u", "origin", "main"]);

    let w = scratch.path().join("w-pr");
    git_ok(scratch.path(), &["clone", &remote, w.to_str().unwrap()]);
    git_ok(&w, &["config", "user.name", "i20rc"]);
    git_ok(&w, &["config", "user.email", "i20rc@nwverse.local"]);
    git_ok(&w, &["checkout", "-b", "feat/review-test"]);
    fs::write(w.join("app.rs"), "fn main() { println!(\"hi\"); }\n").unwrap();
    git_ok(&w, &["add", "app.rs"]);
    git_ok(&w, &["commit", "-m", "add greeting"]);
    let pr_head = git_ok(&w, &["rev-parse", "HEAD"]);
    git_ok(&w, &["push", "-u", "origin", "feat/review-test"]);

    // 1) Nonexistent PR -> 404 on reviews & comments.
    let (nf_r, _) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/999/reviews"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(nf_r, 404);
    let (nf_c, _) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/999/comments"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(nf_c, 404);

    // 2) Reviews RBAC & validation: Reader -> 403, bad event -> 400, REQUEST_CHANGES empty body -> 400.
    let (r_forb, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/reviews"),
        Some(&tokens.reader),
        Some(&json!({"event": "APPROVE"})),
    );
    assert_eq!(r_forb, 403);
    let (bad_ev, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/reviews"),
        Some(&tokens.writer),
        Some(&json!({"event": "SHIP_IT"})),
    );
    assert_eq!(bad_ev, 400);
    let (empty_rc, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/reviews"),
        Some(&tokens.writer),
        Some(&json!({"event": "REQUEST_CHANGES", "body": "   "})),
    );
    assert_eq!(empty_rc, 400);

    // 3) Submit REQUEST_CHANGES and APPROVE; verify author bound to token principal & default commit_id.
    let (rc1, rev1) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/reviews"),
        Some(&tokens.writer),
        Some(&json!({"event": "REQUEST_CHANGES", "body": "please add a test"})),
    );
    assert_eq!(rc1, 201, "create review 1: {rev1}");
    assert_eq!(rev1["state"], "changes_requested");
    assert_eq!(rev1["commit_id"], pr_head);
    assert_eq!(rev1["author"]["login"], "writer-agent");

    let (rc2, rev2) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/changes/1/reviews"),
        Some(&tokens.maintainer),
        Some(&json!({"event": "APPROVE"})),
    );
    assert_eq!(rc2, 201, "create review 2: {rev2}");
    assert_eq!(rev2["state"], "approved");
    assert_eq!(rev2["author"]["login"], "maint-bot");

    let (lr_code, reviews) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/reviews"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lr_code, 200);
    assert_eq!(reviews.as_array().unwrap().len(), 2);

    // 4) Comments validation: Reader -> 403, empty body -> 400, line=0 -> 400, line without path -> 400, path traversal -> 400.
    let (c_forb, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments"),
        Some(&tokens.reader),
        Some(&json!({"body": "hi"})),
    );
    assert_eq!(c_forb, 403);
    for bad in [
        json!({"body": "   "}),
        json!({"body": "x", "path": "app.rs", "line": 0}),
        json!({"body": "x", "line": 1}),
        json!({"body": "x", "path": "../etc/passwd", "line": 1}),
        json!({"body": "x", "path": "\\etc\\passwd", "line": 1}),
        json!({"body": "x", "path": "a/b\\c", "line": 1}),
    ] {
        let (code, _) = api_json(
            addr,
            "POST",
            &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments"),
            Some(&tokens.writer),
            Some(&bad),
        );
        assert_eq!(code, 400, "expected 400 for {bad}");
    }

    // 5) Create conversation comment (Maintainer) + inline comment (Writer); filter by ?path=.
    let (cc1, cmt1) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments"),
        Some(&tokens.maintainer),
        Some(&json!({"body": "overall looks clean"})),
    );
    assert_eq!(cc1, 201, "create comment 1: {cmt1}");
    let cmt1_id = cmt1["id"].as_str().unwrap().to_string();

    let (cc2, cmt2) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/nwverse/{repo}/changes/1/comments"),
        Some(&tokens.writer),
        Some(&json!({"body": "nit: avoid println", "path": "app.rs", "line": 1})),
    );
    assert_eq!(cc2, 201, "create comment 2: {cmt2}");
    assert_eq!(cmt2["path"], "app.rs");
    assert_eq!(cmt2["line"], 1);
    assert_eq!(cmt2["commit_id"], pr_head);
    let cmt2_id = cmt2["id"].as_str().unwrap().to_string();

    let (lc_all, all_cmts) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lc_all, 200);
    assert_eq!(all_cmts.as_array().unwrap().len(), 2);

    let (lc_path, path_cmts) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments?path=app.rs"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lc_path, 200);
    assert_eq!(path_cmts.as_array().unwrap().len(), 1);
    assert_eq!(path_cmts[0]["id"], cmt2_id);

    // 6) Delete comment authorization: Writer cannot delete Maintainer's comment (403); Maintainer can delete Writer's (200); repeat -> 404.
    let (del_forb, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments/{cmt1_id}"),
        Some(&tokens.writer),
        None,
    );
    assert_eq!(
        del_forb, 403,
        "non-owner Writer cannot delete another user's comment"
    );

    let (del_ok, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments/{cmt2_id}"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(del_ok, 200);

    let (del_again, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/nwverse/{repo}/pulls/1/comments/{cmt2_id}"),
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(del_again, 404);
}

#[test]
fn test_issue38_declarative_multi_repo_startup_and_org_bulk_onboarding() {
    let scratch = ScratchDir::new("i38");
    let home_dir = scratch.path().join("home");

    // 1) Bootstrap single-directory home via `graftd init --home`.
    let init_out = Command::new(graftd_bin())
        .args(["init", "--home", home_dir.to_str().unwrap()])
        .output()
        .expect("run graftd init");
    assert!(
        init_out.status.success(),
        "graftd init failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let admin_token = fs::read_to_string(home_dir.join("config/admin.token"))
        .unwrap()
        .trim()
        .to_string();

    // Add a non-admin writer token to verify Admin RBAC on org bulk onboarding.
    let writer_token = "w2-i38-writer-0002";
    let tokens_path = home_dir.join("config/tokens.json");
    let mut tok_list: Vec<Value> =
        serde_json::from_slice(&fs::read(&tokens_path).unwrap()).unwrap();
    tok_list.push(json!({
        "id": "tok-writer-i38",
        "token_sha256": sha256_hex(writer_token),
        "principal": {"kind": "agent", "login": "writer-i38", "role": "write"},
        "role": "write",
        "repos": [],
        "status": "active",
        "created_at": "2026-01-01T00:00:00Z",
    }));
    fs::write(&tokens_path, serde_json::to_vec_pretty(&tok_list).unwrap()).unwrap();

    // 2) Declare repos in BOTH config/graftd.json (`repos` array) and config/repos.json
    //    (using the `spawn-graft.json` owner/repo map shape).
    let graftd_cfg_path = home_dir.join("config/graftd.json");
    let mut graftd_cfg: Value =
        serde_json::from_slice(&fs::read(&graftd_cfg_path).unwrap()).unwrap();
    graftd_cfg["repos"] = json!([
        {"owner": "acme", "name": "core", "default_branch": "main", "mode": "primary"},
        {"owner": "acme", "name": "web", "default_branch": "main", "mode": "primary"}
    ]);
    fs::write(
        &graftd_cfg_path,
        serde_json::to_vec_pretty(&graftd_cfg).unwrap(),
    )
    .unwrap();
    fs::write(
        home_dir.join("config/repos.json"),
        serde_json::to_vec_pretty(&json!({
            "repos": {
                "thinkseek/graft": "primary",
                "thinkseek/ignored": "off"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    // 3) Start graftd --home: all 3 active declared repos must exist and accept git push.
    let addr1 = free_addr();
    let log1 = scratch.path().join("graftd-1.log");
    let guard1 = DaemonGuard::spawn(
        &[
            "--home",
            home_dir.to_str().unwrap(),
            "--listen",
            &addr1.to_string(),
            "--maintenance-interval",
            "0",
        ],
        addr1,
        &log1,
    );

    let (o1_code, o1) = api_json(
        addr1,
        "GET",
        "/api/v1/orgs/acme/repos",
        Some(&admin_token),
        None,
    );
    assert_eq!(o1_code, 200, "GET /orgs/acme/repos: {o1}");
    assert_eq!(o1["org"], "acme");
    assert_eq!(o1["total_count"], 2);

    let (o2_code, o2) = api_json(
        addr1,
        "GET",
        "/api/v1/orgs/thinkseek/repos",
        Some(&admin_token),
        None,
    );
    assert_eq!(o2_code, 200, "GET /orgs/thinkseek/repos: {o2}");
    assert_eq!(o2["total_count"], 1);
    assert_eq!(o2["repos"][0]["name"], "graft");

    // Push a real commit to declaratively reconciled `acme/core`.
    let seed = scratch.path().join("seed-core");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i38"]);
    git_ok(&seed, &["config", "user.email", "i38@acme.local"]);
    fs::write(seed.join("README.md"), "acme core\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "init acme core"]);
    let core_remote = auth_url(addr1, "acme", "core", writer_token);
    git_ok(&seed, &["push", &core_remote, "main"]);

    // 4) Restart graftd --home on a fresh port: declarative reconcile must be idempotent.
    drop(guard1);
    let addr2 = free_addr();
    let log2 = scratch.path().join("graftd-2.log");
    let _guard2 = DaemonGuard::spawn(
        &[
            "--home",
            home_dir.to_str().unwrap(),
            "--listen",
            &addr2.to_string(),
            "--maintenance-interval",
            "0",
        ],
        addr2,
        &log2,
    );
    let (o1_after, o1_body) = api_json(
        addr2,
        "GET",
        "/api/v1/orgs/acme/repos",
        Some(&admin_token),
        None,
    );
    assert_eq!(o1_after, 200);
    assert_eq!(o1_body["total_count"], 2);

    // 5) POST /orgs/{org}/repos/bulk: Writer -> 403, invalid/dup -> 400, Admin -> 200 idempotent.
    let bulk_req = json!({
        "repos": [
            {"name": "core", "mode": "primary"},
            {"name": "cli", "mode": "primary"},
            {"name": "sdk", "default_branch": "main", "mode": "primary"}
        ]
    });
    let (forb, _) = api_json(
        addr2,
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some(writer_token),
        Some(&bulk_req),
    );
    assert_eq!(forb, 403, "Writer must not bulk-onboard org repos");

    let (dup_code, _) = api_json(
        addr2,
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some(&admin_token),
        Some(&json!({"repos": [{"name": "dup"}, {"name": "dup"}]})),
    );
    assert_eq!(dup_code, 400);

    let (bulk_code, bulk_resp) = api_json(
        addr2,
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some(&admin_token),
        Some(&bulk_req),
    );
    assert_eq!(bulk_code, 200, "bulk onboard: {bulk_resp}");
    assert_eq!(bulk_resp["created"].as_array().unwrap().len(), 2);
    assert_eq!(bulk_resp["existing"].as_array().unwrap().len(), 1);
    assert_eq!(bulk_resp["total_count"], 3);

    // Push a real commit to newly bulk-onboarded `acme/cli`.
    let cli_remote = auth_url(addr2, "acme", "cli", writer_token);
    git_ok(&seed, &["push", &cli_remote, "main"]);

    let (final_code, final_org) = api_json(
        addr2,
        "GET",
        "/api/v1/orgs/acme/repos",
        Some(&admin_token),
        None,
    );
    assert_eq!(final_code, 200);
    assert_eq!(final_org["total_count"], 4);
}

#[test]
fn test_issue28_dangling_deletion_scan_and_budget_threshold_alerts() {
    let scratch = ScratchDir::new("i28");
    let tokens = TokenSet {
        reader: "i28-reader".into(),
        writer: "i28-writer".into(),
        maintainer: "i28-maint".into(),
        admin: "i28-admin".into(),
    };
    let (addr, _daemon, _data_dir) = spawn_strict(&scratch, &tokens);

    let (rc, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({
            "owner": "acme",
            "name": "i28",
            "default_branch": "main",
            "mode": "primary"
        })),
    );
    assert_eq!(rc, 201);

    // Seed base branch with .graft/policy.json custom budget_thresholds, hotspot, core_paths,
    // and two files that PR #1 will delete.
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i28"]);
    git_ok(&seed, &["config", "user.email", "i28@acme.local"]);
    fs::create_dir_all(seed.join(".graft")).unwrap();
    fs::create_dir_all(seed.join("src")).unwrap();
    fs::create_dir_all(seed.join("shared")).unwrap();
    fs::create_dir_all(seed.join("core")).unwrap();
    fs::write(
        seed.join(".graft/policy.json"),
        serde_json::to_string_pretty(&json!({
            "hotspots": ["shared/hot.rs"],
            "core_paths": ["core/**"],
            "budget_thresholds": {
                "max_hotspot_changes": 1,
                "max_active_touched_paths": 3,
                "max_active_deletions": 1,
                "max_core_changes": 1
            }
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(seed.join("src/legacy_token.rs"), "pub fn verify() {}\n").unwrap();
    fs::write(seed.join("src/old_helper.rs"), "pub fn help() {}\n").unwrap();
    fs::write(seed.join("shared/hot.rs"), "pub const HOT: u32 = 1;\n").unwrap();
    fs::write(seed.join("core/engine.rs"), "pub fn run() {}\n").unwrap();
    fs::write(seed.join("core/router.rs"), "pub fn route() {}\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "init i28"]);
    let maint_remote = auth_url(addr, "acme", "i28", &tokens.maintainer);
    git_ok(&seed, &["push", &maint_remote, "main"]);
    let remote = auth_url(addr, "acme", "i28", &tokens.writer);

    let make_branch_and_pr = |branch: &str, title: &str, mutate: &dyn Fn(&Path)| -> i64 {
        let wt = scratch.path().join(format!("wt-{branch}"));
        git_ok(
            scratch.path(),
            &["clone", "--branch", "main", &remote, wt.to_str().unwrap()],
        );
        git_ok(&wt, &["config", "user.name", "i28"]);
        git_ok(&wt, &["config", "user.email", "i28@acme.local"]);
        git_ok(&wt, &["checkout", "-b", branch]);
        mutate(&wt);
        git_ok(&wt, &["add", "-A"]);
        git_ok(&wt, &["commit", "-m", title]);
        git_ok(&wt, &["push", "origin", branch]);
        let (code, body) = api_json(
            addr,
            "POST",
            "/api/v1/repos/acme/i28/pulls",
            Some(&tokens.writer),
            Some(&json!({
                "title": title,
                "source_ref": format!("refs/heads/{branch}"),
                "target_branch": "main"
            })),
        );
        assert_eq!(code, 201, "create PR {title}: {body}");
        body["number"].as_i64().unwrap()
    };

    // PR #1: deletes two files, touches hotspot + core.
    let pr1 = make_branch_and_pr("delete-legacy", "delete legacy modules", &|wt| {
        fs::remove_file(wt.join("src/legacy_token.rs")).unwrap();
        fs::remove_file(wt.join("src/old_helper.rs")).unwrap();
        fs::write(wt.join("shared/hot.rs"), "pub const HOT: u32 = 2;\n").unwrap();
        fs::write(wt.join("core/engine.rs"), "pub fn run() { /* v2 */ }\n").unwrap();
    });

    // PR #2: directly modifies the deleted file + touches hotspot + core.
    let pr2 = make_branch_and_pr("touch-deleted", "modify legacy token directly", &|wt| {
        fs::write(
            wt.join("src/legacy_token.rs"),
            "pub fn verify() { /* updated */ }\n",
        )
        .unwrap();
        fs::write(wt.join("shared/hot.rs"), "pub const HOT: u32 = 3;\n").unwrap();
        fs::write(wt.join("core/router.rs"), "pub fn route() { /* v2 */ }\n").unwrap();
    });

    // PR #3: adds a new consumer file referencing `legacy_token` in blob content.
    let pr3 = make_branch_and_pr(
        "ref-deleted",
        "add consumer referencing legacy token",
        &|wt| {
            fs::write(
                wt.join("src/consumer.rs"),
                "use crate::legacy_token::verify;\npub fn call() { verify(); }\n",
            )
            .unwrap();
        },
    );

    // PR #4: unrelated change mentioning `legacy_token_v2` (must NOT trigger false positive).
    let pr4 = make_branch_and_pr("unrelated-v2", "add docs for legacy_token_v2", &|wt| {
        fs::write(
            wt.join("notes.md"),
            "Migrated cleanly to legacy_token_v2 without touching old modules.\n",
        )
        .unwrap();
    });

    let (radar_code, radar) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i28/radar",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(radar_code, 200, "radar failed: {radar}");

    let dangling = radar["dangling_deletions"]
        .as_array()
        .expect("dangling_deletions array");
    assert!(
        dangling.iter().any(|d| {
            d["deleted_path"] == "src/legacy_token.rs"
                && d["deleted_by"] == pr1
                && d["referenced_by"] == pr2
                && d["reason"]["kind"] == "touched_deleted_path"
        }),
        "missing direct TouchedDeletedPath alert: {dangling:?}"
    );
    assert!(
        dangling.iter().any(|d| {
            d["deleted_path"] == "src/legacy_token.rs"
                && d["deleted_by"] == pr1
                && d["referenced_by"] == pr3
                && d["reason"]["kind"] == "content_reference"
                && d["reason"]["referencing_path"] == "src/consumer.rs"
        }),
        "missing ContentReference alert for src/consumer.rs: {dangling:?}"
    );
    assert!(
        !dangling.iter().any(|d| d["referenced_by"] == pr4),
        "false positive dangling alert on unrelated PR #{pr4}: {dangling:?}"
    );

    let budget = radar["budget_alerts"]
        .as_array()
        .expect("budget_alerts array");
    for expected_kind in [
        "hotspot_contention",
        "cumulative_touched_paths",
        "cumulative_deletions",
        "core_blast_spread",
    ] {
        assert!(
            budget.iter().any(|b| b["kind"] == expected_kind),
            "missing budget alert kind {expected_kind}: {budget:?}"
        );
    }
    let del_alert = budget
        .iter()
        .find(|b| b["kind"] == "cumulative_deletions")
        .unwrap();
    assert_eq!(del_alert["current"], 2);
    assert_eq!(del_alert["threshold"], 1);
    assert_eq!(del_alert["changes"], json!([pr1]));

    let core_alert = budget
        .iter()
        .find(|b| b["kind"] == "core_blast_spread")
        .unwrap();
    assert_eq!(core_alert["current"], 2);
    assert_eq!(core_alert["threshold"], 1);
    assert_eq!(core_alert["changes"], json!([pr1, pr2]));
}

#[test]
fn test_issue41_and_33_prometheus_metrics_readyz_and_strict_policy() {
    let scratch = ScratchDir::new("i41_33");
    let tokens = TokenSet {
        reader: "i41-reader".into(),
        writer: "i41-writer".into(),
        maintainer: "i41-maint".into(),
        admin: "i41-admin".into(),
    };
    let (addr, _daemon, _data_dir) = spawn_strict(&scratch, &tokens);

    // 1) GET /readyz is unauthenticated and reports ready=true with store & data_plane ok.
    let (rz_code, rz_body) = api_json(addr, "GET", "/readyz", None, None);
    assert_eq!(rz_code, 200, "/readyz failed: {rz_body}");
    assert_eq!(rz_body["ok"], true);
    assert_eq!(rz_body["ready"], true);
    assert_eq!(rz_body["checks"]["store"], "ok");
    assert_eq!(rz_body["checks"]["data_plane"], "ok");

    // 2) Create two repos so we can test Prometheus metrics + scoped token isolation.
    for repo in ["i41", "other"] {
        let (rc, _) = api_json(
            addr,
            "POST",
            "/api/v1/repos",
            Some(&tokens.admin),
            Some(
                &json!({"owner": "acme", "name": repo, "default_branch": "main", "mode": "primary"}),
            ),
        );
        assert_eq!(rc, 201);
    }

    // Create a repo-scoped Read token restricted only to acme/i41.
    let (sc_code, sc_body) = api_json(
        addr,
        "POST",
        "/api/v1/auth/tokens",
        Some(&tokens.admin),
        Some(&json!({
            "login": "prom-scraper",
            "kind": "agent",
            "role": "read",
            "repos": ["acme/i41"]
        })),
    );
    assert_eq!(sc_code, 201, "create scoped token: {sc_body}");
    let scoped_reader = sc_body["token"].as_str().unwrap().to_string();

    // 3) Strict policy schema validation (#33) on push of `.graft/policy.json`.
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i33"]);
    git_ok(&seed, &["config", "user.email", "i33@acme.local"]);
    fs::create_dir_all(seed.join(".graft")).unwrap();
    let maint_remote = auth_url(addr, "acme", "i41", &tokens.maintainer);

    // 3a) Unknown top-level key ("hotspot_path" typo) -> REJECTED.
    fs::write(
        seed.join(".graft/policy.json"),
        r#"{"hotspot_path":["src/lib.rs"]}"#,
    )
    .unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "bad top-level key"]);
    let bad_top = git_cmd(&seed, &["push", &maint_remote, "main"]);
    assert!(
        !bad_top.status.success(),
        "push with unknown top-level key must fail"
    );
    let stderr_top = String::from_utf8_lossy(&bad_top.stderr);
    assert!(
        stderr_top.contains("invalid_policy") && stderr_top.contains("unknown field"),
        "expected invalid_policy/unknown field, got: {stderr_top}"
    );

    // 3b) Unknown nested key inside budget_thresholds -> REJECTED.
    fs::write(
        seed.join(".graft/policy.json"),
        r#"{"budget_thresholds":{"max_typo":1}}"#,
    )
    .unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "--amend", "-m", "bad nested key"]);
    let bad_nested = git_cmd(&seed, &["push", &maint_remote, "main"]);
    assert!(!bad_nested.status.success());
    let stderr_nested = String::from_utf8_lossy(&bad_nested.stderr);
    assert!(
        stderr_nested.contains("invalid_policy") && stderr_nested.contains("unknown field"),
        "expected nested unknown field reject, got: {stderr_nested}"
    );

    // 3c) Invalid regex inside custom_rules -> REJECTED.
    fs::write(
        seed.join(".graft/policy.json"),
        r#"{"custom_rules":[{"id":"bad-re","pattern":"[unclosed"}]}"#,
    )
    .unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "--amend", "-m", "bad regex"]);
    let bad_re = git_cmd(&seed, &["push", &maint_remote, "main"]);
    assert!(!bad_re.status.success());
    let stderr_re = String::from_utf8_lossy(&bad_re.stderr);
    assert!(
        stderr_re.contains("invalid_policy") && stderr_re.contains("bad-re"),
        "expected invalid regex reject, got: {stderr_re}"
    );

    // 3d) Valid policy.json (with alias + valid budget_thresholds + valid regex) -> ACCEPTED.
    fs::write(
        seed.join(".graft/policy.json"),
        serde_json::to_string_pretty(&json!({
            "hotspots": ["src/hot.rs"],
            "budget_thresholds": {"max_active_deletions": 3},
            "custom_rules": [{"id": "tok", "pattern": "MY_SECRET_[0-9]+"}]
        }))
        .unwrap(),
    )
    .unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "--amend", "-m", "valid policy"]);
    git_ok(&seed, &["push", &maint_remote, "main"]);

    // 4) Prometheus /metrics auth & exposition format (#41).
    let (unauth_code, _, _) = http_call(addr, "GET", "/metrics", &[], None, b"").unwrap();
    assert_eq!(
        unauth_code, 401,
        "GET /metrics must require auth in strict mode"
    );

    let (prom_code, prom_hdrs, prom_bytes) = http_call(
        addr,
        "GET",
        "/metrics",
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(prom_code, 200);
    let ct = prom_hdrs
        .iter()
        .find(|(k, _)| k == "content-type")
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert!(
        ct.starts_with("text/plain; version=0.0.4"),
        "unexpected Content-Type: {ct}"
    );
    let prom_text = String::from_utf8(prom_bytes).unwrap();
    for needle in [
        "# TYPE graft_build_info gauge",
        "graft_build_info{",
        "graft_repos_total 2",
        "graft_runtime_http_auth_denied_total ",
        "graft_quarantine_rejected_total 3",
        "graft_repo_git_pushes_total{repo=\"acme/i41\"} ",
        "graft_repo_quarantine_rejected_total{repo=\"acme/i41\"} 3",
    ] {
        assert!(
            prom_text.contains(needle),
            "Prometheus output missing `{needle}`:\n{prom_text}"
        );
    }

    // 4b) /api/v1/metrics?format=prometheus returns Prometheus text; default remains JSON.
    let (q_code, q_hdrs, q_bytes) = http_call(
        addr,
        "GET",
        "/api/v1/metrics?format=prometheus",
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(q_code, 200);
    assert!(
        q_hdrs
            .iter()
            .any(|(k, v)| k == "content-type" && v.starts_with("text/plain; version=0.0.4"))
    );
    assert!(
        String::from_utf8(q_bytes)
            .unwrap()
            .contains("graft_build_info{")
    );

    let (json_code, json_body) =
        api_json(addr, "GET", "/api/v1/metrics", Some(&tokens.reader), None);
    assert_eq!(json_code, 200);
    assert_eq!(json_body["totals"]["quarantine_rejected"], 3);

    // 4c) Scoped reader calling /metrics must only see acme/i41, never acme/other.
    let (sc_m_code, _, sc_m_bytes) = http_call(
        addr,
        "GET",
        "/metrics",
        &[],
        Some(&bearer(&scoped_reader)),
        b"",
    )
    .unwrap();
    assert_eq!(sc_m_code, 200);
    let sc_text = String::from_utf8(sc_m_bytes).unwrap();
    assert!(sc_text.contains("graft_repos_total 1"), "{sc_text}");
    assert!(sc_text.contains("repo=\"acme/i41\""), "{sc_text}");
    assert!(!sc_text.contains("acme/other"), "scope leak: {sc_text}");
}

#[test]
fn test_issue15_closed_change_retention_window_and_wal_compaction() {
    let scratch = ScratchDir::new("i15");
    let tokens = TokenSet {
        reader: "i15-reader".into(),
        writer: "i15-writer".into(),
        maintainer: "i15-maint".into(),
        admin: "i15-admin".into(),
    };
    let (addr, daemon, data_dir) = spawn_strict(&scratch, &tokens);

    let (rc, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({"owner": "acme", "name": "i15", "default_branch": "main", "mode": "primary"})),
    );
    assert_eq!(rc, 201);

    // Seed base branch + 3 feature branches.
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i15"]);
    git_ok(&seed, &["config", "user.email", "i15@acme.local"]);
    fs::write(seed.join("README.md"), "base\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "init"]);
    let remote = auth_url(addr, "acme", "i15", &tokens.writer);
    git_ok(&seed, &["push", &remote, "main"]);

    let mk_pr = |branch: &str, file: &str| -> i64 {
        git_ok(&seed, &["checkout", "main"]);
        git_ok(&seed, &["checkout", "-b", branch]);
        fs::write(seed.join(file), format!("{branch}\n")).unwrap();
        git_ok(&seed, &["add", "."]);
        git_ok(&seed, &["commit", "-m", branch]);
        git_ok(&seed, &["push", &remote, branch]);
        let (code, body) = api_json(
            addr,
            "POST",
            "/api/v1/repos/acme/i15/pulls",
            Some(&tokens.writer),
            Some(&json!({
                "title": branch,
                "source_ref": format!("refs/heads/{branch}"),
                "target_branch": "main"
            })),
        );
        assert_eq!(code, 201, "create PR {branch}: {body}");
        body["number"].as_i64().unwrap()
    };

    let pr1 = mk_pr("feat-close", "f1.txt");
    let pr2 = mk_pr("feat-merge", "f2.txt");
    let pr3 = mk_pr("feat-open", "f3.txt");
    assert_eq!((pr1, pr2, pr3), (1, 2, 3));

    // Close PR #1 via PATCH, merge PR #2 via land, leave PR #3 open.
    let (cl_code, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i15/pulls/1",
        Some(&tokens.writer),
        Some(&json!({"state": "closed"})),
    );
    assert_eq!(cl_code, 200);
    let (land_code, land_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i15/changes/2/land",
        Some(&tokens.maintainer),
        Some(&json!({})),
    );
    assert_eq!(land_code, 200, "land PR #2: {land_body}");

    // Configure retention window via PATCH /repos/{o}/{r} (wide 3600s -> 0 pruned).
    let (p_code, p_body) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i15",
        Some(&tokens.maintainer),
        Some(&json!({"closed_change_retention_seconds": 3600})),
    );
    assert_eq!(p_code, 200, "patch retention: {p_body}");
    assert_eq!(p_body["closed_change_retention_seconds"], 3600);

    let (m1_code, m1_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i15/maintenance",
        Some(&tokens.maintainer),
        Some(&json!({})),
    );
    assert_eq!(m1_code, 200, "maintenance wide window: {m1_body}");
    assert_eq!(m1_body["closed_changes_pruned"].as_i64().unwrap_or(0), 0);

    // Wait 2s, then set tight 1s retention window and trigger maintenance -> prunes #1 & #2, keeps #3.
    std::thread::sleep(Duration::from_secs(2));
    let (p2_code, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i15",
        Some(&tokens.maintainer),
        Some(&json!({"closed_change_retention_seconds": 1})),
    );
    assert_eq!(p2_code, 200);

    let (m2_code, m2_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i15/maintenance",
        Some(&tokens.maintainer),
        Some(&json!({})),
    );
    assert_eq!(m2_code, 200, "maintenance tight window: {m2_body}");
    assert_eq!(m2_body["closed_changes_pruned"], 2);

    let (list_code, list_body) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i15/pulls?state=all",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(list_code, 200);
    let nums: Vec<i64> = list_body
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["number"].as_i64().unwrap())
        .collect();
    assert_eq!(nums, vec![3], "only open PR #3 must remain: {list_body}");

    // Restart graftd against same data_dir: pruned state persists and next PR gets #4.
    drop(daemon);
    let addr2 = free_addr();
    let tokens_file = scratch.path().join("tokens.json");
    let log2 = scratch.path().join("graftd-2.log");
    let _daemon2 = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr2.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_file.to_str().unwrap(),
            "--maintenance-interval",
            "0",
        ],
        addr2,
        &log2,
    );
    let remote2 = auth_url(addr2, "acme", "i15", &tokens.writer);
    git_ok(&seed, &["checkout", "main"]);
    git_ok(&seed, &["checkout", "-b", "feat-after-prune"]);
    fs::write(seed.join("f4.txt"), "after\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "after prune"]);
    git_ok(&seed, &["push", &remote2, "feat-after-prune"]);
    let (pr4_code, pr4_body) = api_json(
        addr2,
        "POST",
        "/api/v1/repos/acme/i15/pulls",
        Some(&tokens.writer),
        Some(&json!({
            "title": "after prune",
            "source_ref": "refs/heads/feat-after-prune",
            "target_branch": "main"
        })),
    );
    assert_eq!(pr4_code, 201);
    assert_eq!(pr4_body["number"], 4, "numbering must stay monotonic");
}

#[test]
fn test_issue18_odb_reftable_compaction_and_shallow_safety() {
    let scratch = ScratchDir::new("i18");
    let tokens = TokenSet {
        reader: "i18-reader".into(),
        writer: "i18-writer".into(),
        maintainer: "i18-maint".into(),
        admin: "i18-admin".into(),
    };
    let (addr, _daemon, data_dir) = spawn_strict(&scratch, &tokens);

    let (rc, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({"owner": "acme", "name": "i18", "default_branch": "main", "mode": "primary"})),
    );
    assert_eq!(rc, 201);

    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i18"]);
    git_ok(&seed, &["config", "user.email", "i18@acme.local"]);
    fs::write(seed.join("README.md"), "reftable test\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "c1"]);
    let remote = auth_url(addr, "acme", "i18", &tokens.writer);
    git_ok(&seed, &["push", &remote, "main"]);

    // Push 14 separate branch refs so multiple reftable `.ref` slices accumulate.
    for i in 0..14 {
        let b = format!("b-{i:02}");
        git_ok(&seed, &["push", &remote, &format!("HEAD:refs/heads/{b}")]);
    }

    // Upload a CAS artifact and wait 2s so TTL sweep exercises CAS GC too.
    let (art_code, _, _) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/i18/artifacts?name=build.log",
        &[],
        Some(&bearer(&tokens.writer)),
        b"build ok\n",
    )
    .unwrap();
    assert_eq!(art_code, 201);
    std::thread::sleep(Duration::from_secs(2));

    let (m_code, m_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i18/maintenance",
        Some(&tokens.maintainer),
        Some(&json!({"artifact_max_age_seconds": 1, "refresh_bundle": true})),
    );
    assert_eq!(m_code, 200, "maintenance failed: {m_body}");
    assert_eq!(m_body["commit_graph_written"], true);
    assert_eq!(m_body["artifacts_swept"], 1);
    assert!(m_body["bundle_bytes"].as_i64().unwrap_or(0) > 0);
    let ref_before = m_body["ref_tables_before"].as_i64().unwrap_or(0);
    let ref_after = m_body["ref_tables_after"].as_i64().unwrap_or(0);
    assert!(
        ref_before > 1,
        "expected multiple ref fragments before compaction, got {m_body}"
    );
    assert!(
        ref_after <= 1,
        "expected reftable/refs compacted to <=1 fragment, got {m_body}"
    );

    // All 15 branches (main + b-00..b-13) must remain readable after compaction.
    let (refs_code, refs_body) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i18/refs",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(refs_code, 200);
    assert_eq!(refs_body.as_array().unwrap().len(), 15);

    // Shallow boundary safety: place a real shallow boundary file on the bare repo
    // (pointing at main's commit OID) and confirm maintenance never destroys it.
    let bare_dir = data_dir
        .join("dp-repos")
        .join("acme")
        .join("i18")
        .join("repo.git");
    let main_oid = git_ok(&bare_dir, &["rev-parse", "refs/heads/main"])
        .trim()
        .to_string();
    let shallow_file = bare_dir.join("shallow");
    fs::write(&shallow_file, format!("{main_oid}\n")).unwrap();

    let (m2_code, m2_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i18/maintenance",
        Some(&tokens.maintainer),
        Some(&json!({})),
    );
    assert_eq!(m2_code, 200, "shallow maintenance failed: {m2_body}");
    assert!(
        shallow_file.exists(),
        "maintenance must preserve shallow boundary file"
    );
    assert_eq!(fs::read_to_string(&shallow_file).unwrap().trim(), main_oid);
}

#[test]
fn test_issue19_github_aligned_git_data_rest_api() {
    let scratch = ScratchDir::new("i19");
    let tokens = TokenSet {
        reader: "i19-reader".into(),
        writer: "i19-writer".into(),
        maintainer: "i19-maint".into(),
        admin: "i19-admin".into(),
    };
    let (addr, _daemon, data_dir) = spawn_strict(&scratch, &tokens);

    // Create primary repo and a shadow_read_only repo (for write-guard test).
    let (rc1, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({"owner": "acme", "name": "i19", "default_branch": "main", "mode": "primary"})),
    );
    assert_eq!(rc1, 201);
    let (rc2, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({
            "owner": "acme",
            "name": "i19-ro",
            "default_branch": "main",
            "mode": "shadow_read_only",
            "upstream_url": "https://github.com/acme/i19-ro.git"
        })),
    );
    assert_eq!(rc2, 201);

    // Seed two commits on main + one diverged commit on a side branch.
    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i19"]);
    git_ok(&seed, &["config", "user.email", "i19@acme.local"]);
    fs::create_dir_all(seed.join("src/nested")).unwrap();
    fs::write(seed.join("README.md"), "# hello graft\n").unwrap();
    fs::write(
        seed.join("src/nested/mod.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "c1"]);
    let c1_sha = git_ok(&seed, &["rev-parse", "HEAD"]).trim().to_string();
    let c1_tree = git_ok(&seed, &["rev-parse", "HEAD^{tree}"])
        .trim()
        .to_string();
    let blob_sha = git_ok(&seed, &["rev-parse", "HEAD:src/nested/mod.rs"])
        .trim()
        .to_string();

    fs::write(seed.join("README.md"), "# hello graft v2\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "c2"]);
    let c2_sha = git_ok(&seed, &["rev-parse", "HEAD"]).trim().to_string();

    git_ok(&seed, &["checkout", "-b", "diverged", &c1_sha]);
    fs::write(seed.join("diverged.txt"), "side\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "diverged commit"]);
    let div_sha = git_ok(&seed, &["rev-parse", "HEAD"]).trim().to_string();

    let remote = auth_url(addr, "acme", "i19", &tokens.writer);
    git_ok(&seed, &["push", &remote, "main"]);
    git_ok(&seed, &["push", &remote, "diverged"]);

    // 1) GET /git/trees/{sha} (non-recursive + recursive=1, by commit SHA and raw tree SHA).
    let (t1_code, t1) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/acme/i19/git/trees/{c1_tree}"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(t1_code, 200, "non-recursive tree: {t1}");
    assert_eq!(t1["sha"], c1_tree);
    assert_eq!(t1["truncated"], false);
    let t1_paths: Vec<&str> = t1["tree"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(t1_paths.contains(&"README.md"));
    assert!(t1_paths.contains(&"src"));
    assert!(!t1_paths.contains(&"src/nested/mod.rs"));

    let (t2_code, t2) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/acme/i19/git/trees/{c1_sha}?recursive=1"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(t2_code, 200, "recursive tree: {t2}");
    let t2_paths: Vec<&str> = t2["tree"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(
        t2_paths.contains(&"src/nested/mod.rs"),
        "recursive tree missing nested file: {t2_paths:?}"
    );

    // 2) GET /git/blobs/{sha} (base64 + immutable cache header + bad SHA 400).
    let (b_code, b_hdrs, b_bytes) = http_call(
        addr,
        "GET",
        &format!("/api/v1/repos/acme/i19/git/blobs/{blob_sha}"),
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(b_code, 200);
    assert!(
        b_hdrs
            .iter()
            .any(|(k, v)| k == "cache-control" && v.contains("immutable"))
    );
    let b_json: Value = serde_json::from_slice(&b_bytes).unwrap();
    assert_eq!(b_json["sha"], blob_sha);
    assert_eq!(b_json["encoding"], "base64");
    assert_eq!(
        b_json["content"],
        graft_core::wire::encode_base64(b"pub fn answer() -> u32 { 42 }\n")
    );
    let (bad_b_code, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i19/git/blobs/not-a-sha",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(bad_b_code, 400);

    // 3) GET /contents/{path...}?ref= (root dir, subdir, file base64, traversal 400).
    let (cr_code, cr) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i19/contents?ref=main",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(cr_code, 200);
    assert!(
        cr.as_array()
            .unwrap()
            .iter()
            .any(|e| e["name"] == "src" && e["type"] == "dir")
    );

    let (cf_code, cf) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/acme/i19/contents/src/nested/mod.rs?ref={c1_sha}"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(cf_code, 200, "contents file: {cf}");
    assert_eq!(cf["type"], "file");
    assert_eq!(cf["name"], "mod.rs");
    assert_eq!(cf["sha"], blob_sha);
    assert_eq!(
        cf["content"],
        graft_core::wire::encode_base64(b"pub fn answer() -> u32 { 42 }\n")
    );
    let (trav_code, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i19/contents/%2e%2e/secret?ref=main",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(trav_code, 400);

    // 4) POST / PATCH / DELETE /git/refs with FencingEpoch CAS + guards.
    // 4a) ShadowReadOnly repo forbids ref create.
    let (ro_code, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i19-ro/git/refs",
        Some(&tokens.maintainer),
        Some(&json!({"ref": "refs/heads/x", "sha": c1_sha})),
    );
    assert_eq!(ro_code, 403);

    // 4b) Internal/hidden ref namespace rejected.
    let (hid_code, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i19/git/refs",
        Some(&tokens.maintainer),
        Some(&json!({"ref": "refs/graft/cob/evil", "sha": c1_sha})),
    );
    assert_eq!(hid_code, 403);

    // 4c) Create ref atomically -> 201 + fencing_epoch >= 1; duplicate -> 409.
    let (c_ref_code, c_ref) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i19/git/refs",
        Some(&tokens.writer),
        Some(&json!({"ref": "refs/heads/feat/api-ref", "sha": c1_sha})),
    );
    assert_eq!(c_ref_code, 201, "create ref: {c_ref}");
    assert_eq!(c_ref["ref"], "refs/heads/feat/api-ref");
    assert_eq!(c_ref["object"]["sha"], c1_sha);
    let ep1 = c_ref["fencing_epoch"].as_u64().unwrap();
    assert!(ep1 >= 1);

    let (dup_ref_code, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i19/git/refs",
        Some(&tokens.writer),
        Some(&json!({"ref": "refs/heads/feat/api-ref", "sha": c1_sha})),
    );
    assert_eq!(dup_ref_code, 409, "duplicate ref create must 409");

    // 4d) GET /git/ref/heads/feat/api-ref returns created SHA.
    let (g_ref_code, g_ref) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i19/git/ref/heads/feat/api-ref",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(g_ref_code, 200);
    assert_eq!(g_ref["object"]["sha"], c1_sha);

    // 4e) PATCH fast-forward c1 -> c2 succeeds and bumps fencing_epoch; stale CAS -> 409.
    let (cas_bad, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i19/git/refs/heads/feat/api-ref",
        Some(&tokens.writer),
        Some(&json!({"sha": c2_sha, "expected_old_sha": c2_sha})),
    );
    assert_eq!(cas_bad, 409);

    let (ff_code, ff_body) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i19/git/refs/heads/feat/api-ref",
        Some(&tokens.writer),
        Some(&json!({"sha": c2_sha, "expected_old_sha": c1_sha})),
    );
    assert_eq!(ff_code, 200, "FF update: {ff_body}");
    let ep2 = ff_body["fencing_epoch"].as_u64().unwrap();
    assert!(ep2 > ep1);

    // 4f) Non-FF update c2 -> div_sha: without force -> 409; force as Writer -> 403; force as Maintainer -> 200.
    let (non_ff_code, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i19/git/refs/heads/feat/api-ref",
        Some(&tokens.writer),
        Some(&json!({"sha": div_sha, "force": false})),
    );
    assert_eq!(non_ff_code, 409);

    let (force_w_code, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i19/git/refs/heads/feat/api-ref",
        Some(&tokens.writer),
        Some(&json!({"sha": div_sha, "force": true})),
    );
    assert_eq!(force_w_code, 403);

    let (force_m_code, force_m) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i19/git/refs/heads/feat/api-ref",
        Some(&tokens.maintainer),
        Some(&json!({"sha": div_sha, "force": true})),
    );
    assert_eq!(force_m_code, 200, "maintainer force update: {force_m}");
    assert_eq!(force_m["object"]["sha"], div_sha);
    assert!(force_m["fencing_epoch"].as_u64().unwrap() > ep2);

    // 4g) DELETE default branch forbidden (403); DELETE feature branch -> 204 then GET -> 404.
    let (del_main, _) = api_json(
        addr,
        "DELETE",
        "/api/v1/repos/acme/i19/git/refs/heads/main",
        Some(&tokens.maintainer),
        None,
    );
    assert_eq!(del_main, 403);

    let (del_feat, _, _) = http_call(
        addr,
        "DELETE",
        "/api/v1/repos/acme/i19/git/refs/heads/feat/api-ref",
        &[],
        Some(&bearer(&tokens.writer)),
        b"",
    )
    .unwrap();
    assert_eq!(del_feat, 204);

    let (gone_code, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i19/git/ref/heads/feat/api-ref",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(gone_code, 404);

    // 5) Hidden-ref read enforcement across /git/ref, /contents, and /git/trees.
    let bare_dir = data_dir
        .join("dp-repos")
        .join("acme")
        .join("i19")
        .join("repo.git");
    git_ok(
        &bare_dir,
        &["update-ref", "refs/graft/audit-secret", &c1_sha],
    );
    git_ok(
        &bare_dir,
        &["update-ref", "refs/heads/artifacts/hidden", &c1_sha],
    );
    for hidden_path in [
        "/api/v1/repos/acme/i19/git/ref/refs/graft/audit-secret",
        "/api/v1/repos/acme/i19/git/ref/graft/audit-secret",
        "/api/v1/repos/acme/i19/git/ref/heads/artifacts/hidden",
        "/api/v1/repos/acme/i19/contents/README.md?ref=refs/graft/audit-secret",
        "/api/v1/repos/acme/i19/contents/README.md?ref=graft/audit-secret",
        "/api/v1/repos/acme/i19/contents/README.md?ref=refs/heads/artifacts/hidden",
        "/api/v1/repos/acme/i19/contents/README.md?ref=artifacts/hidden",
        "/api/v1/repos/acme/i19/git/trees/refs%2Fgraft%2Faudit-secret",
        "/api/v1/repos/acme/i19/git/trees/refs%2Fheads%2Fartifacts%2Fhidden",
        "/api/v1/repos/acme/i19/git/commits/refs%2Fgraft%2Faudit-secret",
        "/api/v1/repos/acme/i19/git/commits/graft%2Faudit-secret",
        "/api/v1/repos/acme/i19/git/commits/refs%2Fheads%2Fartifacts%2Fhidden",
        "/api/v1/repos/acme/i19/git/blobs/refs%2Fgraft%2Faudit-secret",
        "/api/v1/repos/acme/i19/git/blobs/graft%2Faudit-secret",
        "/api/v1/repos/acme/i19/tree?ref=refs/graft/audit-secret",
        "/api/v1/repos/acme/i19/tree?ref=graft/audit-secret",
        "/api/v1/repos/acme/i19/tree?ref=refs/heads/artifacts/hidden",
        "/api/v1/repos/acme/i19/blob?ref=refs/graft/audit-secret&path=README.md",
        "/api/v1/repos/acme/i19/blob?ref=artifacts/hidden&path=README.md",
        "/api/v1/repos/acme/i19/commits?ref=refs/graft/audit-secret",
        "/api/v1/repos/acme/i19/commits?ref=artifacts/hidden",
        "/api/v1/repos/acme/i19/commits/graft%2Faudit-secret/diff",
        "/api/v1/repos/acme/i19/commits/refs%2Fgraft%2Faudit-secret/diff",
        "/api/v1/repos/acme/i19/commits/refs%2Fheads%2Fartifacts%2Fhidden/diff",
        "/api/v1/repos/acme/i19/compare/graft%2Faudit-secret...main",
        "/api/v1/repos/acme/i19/compare/main...refs%2Fgraft%2Faudit-secret",
        "/api/v1/repos/acme/i19/compare/main...artifacts%2Fhidden",
    ] {
        let (code, body) = api_json(addr, "GET", hidden_path, Some(&tokens.reader), None);
        assert_eq!(
            code, 404,
            "hidden ref route {hidden_path} must 404, got {body}"
        );
    }
    let (all_code, all_ref) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i19/git/ref/refs/graft/audit-secret?view=all",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(all_code, 200);
    assert_eq!(all_ref["object"]["sha"], c1_sha);
    for allowed_path in [
        "/api/v1/repos/acme/i19/tree?ref=refs/graft/audit-secret&view=all",
        "/api/v1/repos/acme/i19/commits?ref=refs/graft/audit-secret&view=all",
        "/api/v1/repos/acme/i19/git/commits/refs%2Fgraft%2Faudit-secret?view=all",
    ] {
        let (code, body) = api_json(addr, "GET", allowed_path, Some(&tokens.reader), None);
        assert_eq!(
            code, 200,
            "view=all should allow hidden revision {allowed_path}, got {body}"
        );
    }
}

#[test]
fn test_issue11_auto_bundle_uri_incremental_rotation_and_cold_clone() {
    let scratch = ScratchDir::new("i11");
    let tokens = TokenSet {
        reader: "i11-reader".into(),
        writer: "i11-writer".into(),
        maintainer: "i11-maint".into(),
        admin: "i11-admin".into(),
    };
    let addr = free_addr();
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let tokens_file = tokens.write_tokens_file(scratch.path());
    let log = scratch.path().join("graftd.log");

    // Spawn graftd with GRAFT_BUNDLE_MAX_INCREMENTALS=2 so the 3rd advance rotates base.
    let bin = graftd_bin();
    let log_file = fs::File::create(&log).unwrap();
    let child = Command::new(&bin)
        .args([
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
        ])
        .env("GRAFT_BUNDLE_MAX_INCREMENTALS", "2")
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .expect("spawn graftd");
    let mut guard = DaemonGuard { child };
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Ok(Some(st)) = guard.child.try_wait() {
            panic!(
                "graftd exited early ({st}): {}",
                fs::read_to_string(&log).unwrap_or_default()
            );
        }
        if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, b"") {
            break;
        }
        assert!(Instant::now() < deadline, "graftd healthz timeout");
        std::thread::sleep(Duration::from_millis(50));
    }
    let _daemon = guard;

    let (rc, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({"owner": "acme", "name": "i11", "default_branch": "main", "mode": "primary"})),
    );
    assert_eq!(rc, 201);

    let seed = scratch.path().join("seed");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", seed.to_str().unwrap()],
    );
    git_ok(&seed, &["config", "user.name", "i11"]);
    git_ok(&seed, &["config", "user.email", "i11@acme.local"]);
    let write_remote = auth_url(addr, "acme", "i11", &tokens.writer);
    let read_remote = auth_url(addr, "acme", "i11", &tokens.reader);

    let push_commit = |name: &str, body: &str| -> String {
        fs::write(seed.join(name), body).unwrap();
        git_ok(&seed, &["add", "."]);
        git_ok(&seed, &["commit", "-m", name]);
        git_ok(&seed, &["push", &write_remote, "main"]);
        git_ok(&seed, &["rev-parse", "HEAD"]).trim().to_string()
    };
    let refresh = || -> Value {
        let (c, b) = api_json(
            addr,
            "POST",
            "/api/v1/repos/acme/i11/maintenance",
            Some(&tokens.maintainer),
            Some(&json!({"refresh_bundle": true})),
        );
        assert_eq!(c, 200, "refresh_bundle: {b}");
        b
    };

    // 1) Base bundle (large enough so small incrementals stay below size rotation threshold).
    let base_payload: String = (0..1200)
        .map(|i| format!("base-line-{i:04}-{:08x}\n", i * 2654435761u64))
        .collect();
    let c1 = push_commit("base.txt", &base_payload);
    let m1 = refresh();
    assert!(m1["bundle_bytes"].as_i64().unwrap_or(0) > 0);
    let (l1_code, _, l1_bytes) = http_call(
        addr,
        "GET",
        "/acme/i11/bundles/list",
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(l1_code, 200);
    let l1 = String::from_utf8(l1_bytes).unwrap();
    assert!(l1.contains("heuristic = creationToken"), "{l1}");
    assert!(l1.contains("base.bundle"), "{l1}");
    assert!(l1.contains("creationToken = 1"), "{l1}");

    // Cold clone with real git --bundle-uri.
    let list_url = format!("http://x:{}@{addr}/acme/i11/bundles/list", tokens.reader);
    let clone1 = scratch.path().join("clone1");
    git_ok(
        scratch.path(),
        &[
            "-c",
            "transfer.bundleURI=true",
            "clone",
            "--bundle-uri",
            &list_url,
            &read_remote,
            clone1.to_str().unwrap(),
        ],
    );
    assert_eq!(git_ok(&clone1, &["rev-parse", "HEAD"]).trim(), c1);
    assert_eq!(
        git_ok(&clone1, &["config", "--get", "fetch.bundleCreationToken"]).trim(),
        "1"
    );

    // 2) Commit 2 -> incremental bundle inc-2.bundle (token=2) + HTTP Range 206/416 proof.
    let c2 = push_commit("inc2.txt", "second commit\n");
    let _ = refresh();
    let (l2_code, _, l2_bytes) = http_call(
        addr,
        "GET",
        "/acme/i11/bundles/list",
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(l2_code, 200);
    let l2 = String::from_utf8(l2_bytes).unwrap();
    assert!(l2.contains("inc-2.bundle"), "expected inc-2.bundle: {l2}");
    assert!(l2.contains("creationToken = 2"), "{l2}");

    // Range request on incremental bundle -> 206 Partial Content; out-of-range -> 416.
    let (r206, r206_hdrs, r206_body) = http_call(
        addr,
        "GET",
        "/acme/i11/bundles/inc-2.bundle",
        &[("Range", "bytes=0-15")],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(r206, 206);
    assert_eq!(r206_body.len(), 16);
    assert!(r206_body.starts_with(b"# v2 git bundle"));
    assert!(
        r206_hdrs
            .iter()
            .any(|(k, v)| k == "content-range" && v.starts_with("bytes 0-15/"))
    );
    let (r416, _, _) = http_call(
        addr,
        "GET",
        "/acme/i11/bundles/inc-2.bundle",
        &[("Range", "bytes=9999999-")],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(r416, 416);

    // Non-bundle metadata files under bundles/ must never be exposed via HTTP.
    let (man_code, _, _) = http_call(
        addr,
        "GET",
        "/acme/i11/bundles/manifest.json",
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(man_code, 404);

    // Incremental fetch in clone1 advances fetch.bundleCreationToken to 2.
    git_ok(
        &clone1,
        &["-c", "transfer.bundleURI=true", "fetch", "origin"],
    );
    assert_eq!(git_ok(&clone1, &["rev-parse", "origin/main"]).trim(), c2);
    assert_eq!(
        git_ok(&clone1, &["config", "--get", "fetch.bundleCreationToken"]).trim(),
        "2"
    );

    // 3) Commit 3 -> inc-3.bundle (token=3, reaching max_incrementals=2); cold clone unbundles full chain.
    let c3 = push_commit("inc3.txt", "third commit\n");
    let _ = refresh();
    let clone2 = scratch.path().join("clone2");
    git_ok(
        scratch.path(),
        &[
            "-c",
            "transfer.bundleURI=true",
            "clone",
            "--bundle-uri",
            &list_url,
            &read_remote,
            clone2.to_str().unwrap(),
        ],
    );
    assert_eq!(git_ok(&clone2, &["rev-parse", "HEAD"]).trim(), c3);
    assert_eq!(
        git_ok(&clone2, &["config", "--get", "fetch.bundleCreationToken"]).trim(),
        "3"
    );

    // 4) Commit 4 -> exceeds max_incrementals=2 -> rotates base.bundle with monotonic token=4
    //    and prunes superseded inc-2.bundle & inc-3.bundle from DP disk + HTTP.
    let c4 = push_commit("rot4.txt", "fourth commit triggers base rotation\n");
    let _ = refresh();
    let (l4_code, _, l4_bytes) = http_call(
        addr,
        "GET",
        "/acme/i11/bundles/list",
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(l4_code, 200);
    let l4 = String::from_utf8(l4_bytes).unwrap();
    assert!(
        l4.contains("creationToken = 4"),
        "monotonic rotated token: {l4}"
    );
    assert!(
        !l4.contains("inc-2.bundle"),
        "stale inc-2 still listed: {l4}"
    );
    assert!(
        !l4.contains("inc-3.bundle"),
        "stale inc-3 still listed: {l4}"
    );

    let bundles_dir = data_dir
        .join("dp-repos")
        .join("acme")
        .join("i11")
        .join("bundles");
    assert!(bundles_dir.join("base.bundle").is_file());
    assert!(!bundles_dir.join("inc-2.bundle").exists());
    assert!(!bundles_dir.join("inc-3.bundle").exists());

    let (old_inc_http, _, _) = http_call(
        addr,
        "GET",
        "/acme/i11/bundles/inc-2.bundle",
        &[],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(old_inc_http, 404);

    // Fresh cold clone against rotated base succeeds cleanly.
    let clone3 = scratch.path().join("clone3");
    git_ok(
        scratch.path(),
        &[
            "-c",
            "transfer.bundleURI=true",
            "clone",
            "--bundle-uri",
            &list_url,
            &read_remote,
            clone3.to_str().unwrap(),
        ],
    );
    assert_eq!(git_ok(&clone3, &["rev-parse", "HEAD"]).trim(), c4);
    assert_eq!(
        git_ok(&clone3, &["config", "--get", "fetch.bundleCreationToken"]).trim(),
        "4"
    );

    // Strict CP/DP disk boundary: zero .bundle files under cp-state.
    let cp_state = data_dir.join("cp-state");
    let mut stack = vec![cp_state];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = fs::read_dir(&d) {
            for ent in rd.flatten() {
                let p = ent.path();
                if p.is_dir() {
                    stack.push(p);
                } else {
                    assert!(
                        p.extension().is_none_or(|e| e != "bundle"),
                        "bundle leaked into cp-state: {}",
                        p.display()
                    );
                }
            }
        }
    }
}

#[test]
fn test_issue40_streaming_cas_artifacts_range_and_migrator() {
    let scratch = ScratchDir::new("i40");
    let tokens = TokenSet {
        reader: "i40-reader".into(),
        writer: "i40-writer".into(),
        maintainer: "i40-maint".into(),
        admin: "i40-admin".into(),
    };
    let (addr, _daemon, data_dir) = spawn_strict(&scratch, &tokens);

    let (rc, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({"owner": "acme", "name": "i40", "default_branch": "main", "mode": "primary"})),
    );
    assert_eq!(rc, 201);

    // 1) Stream an 8 MiB payload via chunked Transfer-Encoding (proves streaming SHA-256 + no CP disk bytes).
    let payload: Vec<u8> = (0..(8 * 1024 * 1024))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let expected_digest = graft_core::wire::sha256_hex_bytes(&payload);

    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    let _ = sock.set_read_timeout(Some(Duration::from_secs(60)));
    let _ = sock.set_write_timeout(Some(Duration::from_secs(60)));
    let req_head = format!(
        "POST /api/v1/repos/acme/i40/artifacts?name=recording.bin&change=7 HTTP/1.1\r\n\
         Host: {addr}\r\nAuthorization: Bearer {}\r\nContent-Type: application/octet-stream\r\n\
         Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
        tokens.writer
    );
    sock.write_all(req_head.as_bytes()).unwrap();
    for chunk in payload.chunks(256 * 1024) {
        graft_core::http_body::write_chunk(&mut sock, chunk).unwrap();
    }
    graft_core::http_body::finish_chunked(&mut sock).unwrap();
    let mut raw_resp = Vec::new();
    sock.read_to_end(&mut raw_resp).unwrap();
    let split = raw_resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let resp_head = String::from_utf8_lossy(&raw_resp[..split]);
    assert!(
        resp_head.starts_with("HTTP/1.1 201 "),
        "chunked upload failed: {resp_head}"
    );
    let put_meta: Value = serde_json::from_slice(&raw_resp[split + 4..]).unwrap();
    assert_eq!(put_meta["digest"], expected_digest);
    assert_eq!(put_meta["size_bytes"], payload.len() as i64);
    assert_eq!(put_meta["change_number"], 7);

    // CP state must hold only small metadata JSON, never the 8 MiB binary payload.
    let cp_repo_json = data_dir.join("cp-state").join("acme").join("i40.json");
    assert!(
        fs::metadata(&cp_repo_json).unwrap().len() < 64 * 1024,
        "artifact binary leaked into cp-state"
    );
    // Stored CAS blob and artifact directories must preserve owner-only permissions (0600 / 0700).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let art_root = data_dir.join("dp-artifacts").join("acme").join("i40");
        let art_shard = art_root.join(&expected_digest[..2]);
        let blob_path = art_shard.join(&expected_digest);
        assert_eq!(
            fs::metadata(&blob_path).unwrap().permissions().mode() & 0o777,
            0o600,
            "CAS blob must be mode 0600"
        );
        assert_eq!(
            fs::metadata(&art_root).unwrap().permissions().mode() & 0o777,
            0o700,
            "artifact root dir must be mode 0700"
        );
        assert_eq!(
            fs::metadata(&art_shard).unwrap().permissions().mode() & 0o777,
            0o700,
            "artifact shard dir must be mode 0700"
        );
    }

    // 2) HTTP Range (206 / suffix / 416) & ETag (If-None-Match -> 304) streaming download.
    let art_path = format!("/api/v1/repos/acme/i40/artifacts/{expected_digest}");
    let (r206, h206, b206) = http_call(
        addr,
        "GET",
        &art_path,
        &[("Range", "bytes=1024-2047")],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(r206, 206);
    assert_eq!(b206, &payload[1024..2048]);
    assert!(
        h206.iter()
            .any(|(k, v)| k == "accept-ranges" && v == "bytes")
    );
    assert!(
        h206.iter()
            .any(|(k, v)| k == "content-range" && v == "bytes 1024-2047/8388608")
    );
    assert!(
        h206.iter()
            .any(|(k, v)| k == "etag" && v == &format!("\"{expected_digest}\""))
    );

    let (suf_code, _, suf_body) = http_call(
        addr,
        "GET",
        &art_path,
        &[("Range", "bytes=-64")],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(suf_code, 206);
    assert_eq!(suf_body, &payload[payload.len() - 64..]);

    let (r416, h416, _) = http_call(
        addr,
        "GET",
        &art_path,
        &[("Range", "bytes=99999999-")],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(r416, 416);
    assert!(
        h416.iter()
            .any(|(k, v)| k == "content-range" && v == "bytes */8388608")
    );

    let (r304, _, b304) = http_call(
        addr,
        "GET",
        &art_path,
        &[("If-None-Match", &format!("\"{expected_digest}\""))],
        Some(&bearer(&tokens.reader)),
        b"",
    )
    .unwrap();
    assert_eq!(r304, 304);
    assert!(b304.is_empty());

    // 3) GET /artifacts?change=<n> filter (+ invalid -> 400).
    let (p2_code, _, _) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/i40/artifacts?name=trace.log&change=8",
        &[],
        Some(&bearer(&tokens.writer)),
        b"change-8-log\n",
    )
    .unwrap();
    assert_eq!(p2_code, 201);

    let (all_code, all_list) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i40/artifacts",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(all_code, 200);
    assert_eq!(all_list.as_array().unwrap().len(), 2);

    let (c7_code, c7_list) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i40/artifacts?change=7",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c7_code, 200);
    assert_eq!(c7_list.as_array().unwrap().len(), 1);
    assert_eq!(c7_list[0]["digest"], expected_digest);

    let (c8_code, c8_list) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i40/artifacts?change=8",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c8_code, 200);
    assert_eq!(c8_list.as_array().unwrap().len(), 1);
    assert_eq!(c8_list[0]["filename"], "trace.log");

    let (bad_q_code, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i40/artifacts?change=notanumber",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(bad_q_code, 400);

    // 4) `graft artifact migrate-refs` offline migration against a local repo with `artifacts/*` refs.
    let graft_cli = graftd_bin().with_file_name("graft");
    assert!(
        graft_cli.is_file(),
        "expected sibling graft CLI binary at {}",
        graft_cli.display()
    );
    let local_repo = scratch.path().join("legacy-repo");
    git_ok(
        scratch.path(),
        &["init", "-b", "main", local_repo.to_str().unwrap()],
    );
    git_ok(&local_repo, &["config", "user.name", "i40"]);
    git_ok(&local_repo, &["config", "user.email", "i40@acme.local"]);
    fs::write(local_repo.join("README.md"), "main stays untouched\n").unwrap();
    git_ok(&local_repo, &["add", "."]);
    git_ok(&local_repo, &["commit", "-m", "main"]);

    git_ok(&local_repo, &["checkout", "--orphan", "artifacts/run-1"]);
    git_ok(&local_repo, &["rm", "-rf", "."]);
    fs::write(local_repo.join("report.txt"), "run-1 report payload\n").unwrap();
    git_ok(&local_repo, &["add", "."]);
    git_ok(&local_repo, &["commit", "-m", "art run 1"]);

    git_ok(&local_repo, &["checkout", "--orphan", "artifacts/run-2"]);
    git_ok(&local_repo, &["rm", "-rf", "."]);
    fs::write(local_repo.join("trace.bin"), [0u8, 1, 2, 3, 255]).unwrap();
    git_ok(&local_repo, &["add", "."]);
    git_ok(&local_repo, &["commit", "-m", "art run 2"]);

    // 4a) --dry-run produces deterministic local manifest without uploading.
    let dry_out = Command::new(&graft_cli)
        .args([
            "artifact",
            "migrate-refs",
            "--git-dir",
            local_repo.to_str().unwrap(),
            "--prefix",
            "refs/heads/artifacts/",
            "--dry-run",
            "--json",
        ])
        .output()
        .expect("run graft dry-run");
    assert!(
        dry_out.status.success(),
        "dry-run failed: {}",
        String::from_utf8_lossy(&dry_out.stderr)
    );
    let dry_json: Value = serde_json::from_slice(&dry_out.stdout).unwrap();
    assert_eq!(dry_json["dry_run"], true);
    assert_eq!(dry_json["refs_scanned"], 2);
    assert_eq!(dry_json["blobs_migrated"], 2);

    // 4b) Live migration uploads blobs to CAS and writes deterministic --out manifest.
    let manifest_file = scratch.path().join("migration-manifest.json");
    let live_out = Command::new(&graft_cli)
        .args([
            "artifact",
            "migrate-refs",
            "acme/i40",
            "--server",
            &format!("http://{addr}"),
            "--token",
            &tokens.writer,
            "--git-dir",
            local_repo.to_str().unwrap(),
            "--prefix",
            "refs/heads/artifacts/",
            "--out",
            manifest_file.to_str().unwrap(),
            "--json",
        ])
        .output()
        .expect("run graft live migrate-refs");
    assert!(
        live_out.status.success(),
        "live migrate-refs failed: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_json: Value = serde_json::from_slice(&fs::read(&manifest_file).unwrap()).unwrap();
    assert_eq!(live_json["dry_run"], false);
    assert_eq!(live_json["refs_scanned"], 2);
    assert_eq!(live_json["blobs_migrated"], 2);
    for entry in live_json["entries"].as_array().unwrap() {
        let dig = entry["cas_digest"].as_str().unwrap();
        let (dl_code, _, dl_bytes) = http_call(
            addr,
            "GET",
            &format!("/api/v1/repos/acme/i40/artifacts/{dig}"),
            &[],
            Some(&bearer(&tokens.reader)),
            b"",
        )
        .unwrap();
        assert_eq!(dl_code, 200);
        assert_eq!(dl_bytes.len() as u64, entry["size_bytes"].as_u64().unwrap());
    }
}

#[test]
fn test_issue37_shadow_telemetry_and_drift_prediction_ledger() {
    let scratch = ScratchDir::new("i37");
    let tokens = TokenSet {
        reader: "w6-i37-reader-0001".into(),
        writer: "w6-i37-writer-0002".into(),
        maintainer: "w6-i37-maint-0003".into(),
        admin: "w6-i37-admin-0004".into(),
    };
    let (addr, _guard, _data_dir) = spawn_strict(&scratch, &tokens);

    // Local bare upstream repo with main + 5 real branches exercising all 5 DriftOutcome states.
    let upstream = scratch.path().join("upstream.git");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(
        scratch.path(),
        &["init", "--bare", "-b", "main", upstream.to_str().unwrap()],
    );

    let work = init_work(&scratch.path().join("work"));
    git_ok(&work, &["remote", "add", "up", upstream.to_str().unwrap()]);
    fs::write(work.join("shared.txt"), "base\n").unwrap();
    fs::write(work.join("pair_a.txt"), "a base\n").unwrap();
    fs::write(work.join("pair_b.txt"), "b base\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "base"]);
    let base_sha = git_ok(&work, &["rev-parse", "HEAD"]);

    // Advance main so branches off base_sha touching shared.txt conflict with main.
    fs::write(work.join("shared.txt"), "main v2\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "main v2"]);
    let main_v2 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "up", "main"]);

    // Branch 1: feat/fix-merge conflicts with main on shared.txt (will be fixed + merged -> MergedAfterFix).
    git_ok(&work, &["checkout", "-b", "feat/fix-merge", &base_sha]);
    fs::write(work.join("shared.txt"), "fix-merge conflict\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "feat fix-merge v1"]);
    git_ok(&work, &["push", "up", "feat/fix-merge"]);

    // Pair A (off main_v2): feat/fp-merge & feat/fp-peer both edit pair_a.txt -> pairwise conflict.
    git_ok(&work, &["checkout", "-b", "feat/fp-merge", &main_v2]);
    fs::write(work.join("pair_a.txt"), "fp-merge line\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "feat fp-merge"]);
    git_ok(&work, &["push", "up", "feat/fp-merge"]);

    git_ok(&work, &["checkout", "-b", "feat/fp-peer", &main_v2]);
    fs::write(work.join("pair_a.txt"), "fp-peer line\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "feat fp-peer"]);
    git_ok(&work, &["push", "up", "feat/fp-peer"]);

    // Pair B (off main_v2): feat/reg-merge & feat/close both edit pair_b.txt -> pairwise conflict.
    git_ok(&work, &["checkout", "-b", "feat/reg-merge", &main_v2]);
    fs::write(work.join("pair_b.txt"), "reg-merge line\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "feat reg-merge"]);
    git_ok(&work, &["push", "up", "feat/reg-merge"]);

    git_ok(&work, &["checkout", "-b", "feat/close", &main_v2]);
    fs::write(work.join("pair_b.txt"), "close line\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "feat close"]);
    git_ok(&work, &["push", "up", "feat/close"]);

    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "i37",
        json!({
            "mode": "primary",
            "default_branch": "main",
            "upstream_url": upstream.to_str().unwrap(),
        }),
    );

    // Tick 1: real shadow sync ingests all 5 branches and alerts all 5 PRs.
    let (s1_code, s1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i37/shadow/sync",
        Some(&tokens.writer),
        Some(&json!({"fetch_all_kept": true})),
    );
    assert_eq!(s1_code, 200, "tick 1 sync failed: {s1}");
    assert!(
        s1["drift_alerts"].as_array().unwrap().len() >= 3,
        "expected conflict + pairwise alerts: {s1}"
    );

    let (p_code, pulls) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i37/pulls?state=open",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(p_code, 200);
    let mut pr_by_ref: HashMap<String, (i64, String)> = HashMap::new();
    for pr in pulls.as_array().unwrap() {
        pr_by_ref.insert(
            pr["source_ref"].as_str().unwrap().to_string(),
            (
                pr["number"].as_i64().unwrap(),
                pr["head_oid"].as_str().unwrap().to_string(),
            ),
        );
    }
    assert_eq!(pr_by_ref.len(), 5, "all 5 branches tracked as PRs");

    let (n_fix, _) = pr_by_ref["refs/heads/feat/fix-merge"].clone();
    let (n_fp, _) = pr_by_ref["refs/heads/feat/fp-merge"].clone();
    let (n_peer, _) = pr_by_ref["refs/heads/feat/fp-peer"].clone();
    let (n_reg, reg_head) = pr_by_ref["refs/heads/feat/reg-merge"].clone();
    let (n_close, _) = pr_by_ref["refs/heads/feat/close"].clone();

    let graft_url = auth_url(addr, "acme", "i37", &tokens.writer);
    git_ok(&work, &["remote", "add", "graft", &graft_url]);

    // 1) feat/close -> closed without merge (ClosedWithoutMerge: hit + early interception).
    let (cl_code, _) = api_json(
        addr,
        "PATCH",
        &format!("/api/v1/repos/acme/i37/pulls/{n_close}"),
        Some(&tokens.maintainer),
        Some(&json!({"state": "closed"})),
    );
    assert_eq!(cl_code, 200);
    git_ok(&work, &["push", "up", ":refs/heads/feat/close"]);

    // 2) feat/fp-merge -> merged UNCHANGED with no failed check (MergedUnchanged: false positive).
    let (m_fp_code, m_fp) = api_json(
        addr,
        "PUT",
        &format!("/api/v1/repos/acme/i37/pulls/{n_fp}/merge"),
        Some(&tokens.maintainer),
        Some(&json!({"merge_method": "squash"})),
    );
    assert_eq!(m_fp_code, 200, "merge fp-merge: {m_fp}");
    git_ok(&work, &["push", "up", ":refs/heads/feat/fp-merge"]);

    // 3) feat/reg-merge -> failing check recorded on head, then merged (MainRegressionConfirmed: hit).
    let (att_code, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/acme/i37/commits/{reg_head}/check-runs"),
        Some(&tokens.maintainer),
        Some(&json!({"check_id": "unit", "verdict": "fail", "summary": "regression on pair_b"})),
    );
    assert_eq!(att_code, 201);
    let (m_reg_code, m_reg) = api_json(
        addr,
        "PUT",
        &format!("/api/v1/repos/acme/i37/pulls/{n_reg}/merge"),
        Some(&tokens.maintainer),
        Some(&json!({"merge_method": "squash"})),
    );
    assert_eq!(m_reg_code, 200, "merge reg-merge: {m_reg}");
    git_ok(&work, &["push", "up", ":refs/heads/feat/reg-merge"]);

    // 4) feat/fix-merge -> rebased cleanly onto latest graft main, pushed (updates head_oid), then merged (MergedAfterFix: hit).
    git_ok(&work, &["fetch", "graft", "main"]);
    let latest_main = git_ok(&work, &["rev-parse", "FETCH_HEAD"]);
    git_ok(&work, &["checkout", "-B", "feat/fix-merge", &latest_main]);
    fs::write(work.join("shared.txt"), "main v2\nresolved cleanly\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "feat fix-merge v2 clean"]);
    git_ok(&work, &["push", "--force", "graft", "feat/fix-merge"]);
    let (m_fix_code, m_fix) = api_json(
        addr,
        "PUT",
        &format!("/api/v1/repos/acme/i37/pulls/{n_fix}/merge"),
        Some(&tokens.maintainer),
        Some(&json!({"merge_method": "squash"})),
    );
    assert_eq!(m_fix_code, 200, "merge fix-merge: {m_fix}");
    git_ok(&work, &["push", "up", ":refs/heads/feat/fix-merge"]);

    // 5) feat/fp-peer -> rebased cleanly onto latest graft main and stays OPEN (ConflictResolved: hit + early interception).
    git_ok(&work, &["fetch", "graft", "main"]);
    let post_land_main = git_ok(&work, &["rev-parse", "FETCH_HEAD"]);
    git_ok(
        &work,
        &[
            "push",
            "--force",
            "up",
            &format!("{post_land_main}:refs/heads/main"),
        ],
    );
    git_ok(&work, &["checkout", "-B", "feat/fp-peer", &post_land_main]);
    fs::write(work.join("pair_a.txt"), "fp-merge line\nfp-peer clean\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "feat fp-peer resolved"]);
    git_ok(&work, &["push", "--force", "up", "feat/fp-peer"]);

    // Tick 2: real shadow sync reconciles all 5 previously alerted PRs.
    let (s2_code, s2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/i37/shadow/sync",
        Some(&tokens.writer),
        Some(&json!({"fetch_all_kept": true})),
    );
    assert_eq!(s2_code, 200, "tick 2 sync failed: {s2}");
    assert_eq!(s2["drift_alerts"].as_array().map_or(0, Vec::len), 0);

    // Fetch ShadowReport and verify exact Phase 0 prediction hit-rate ledger math.
    let (r_code, rep) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i37/shadow/report",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(r_code, 200, "shadow report: {rep}");
    assert_eq!(rep["samples_count"], 2);
    assert_eq!(rep["total_alerted_prs"], 5);
    assert_eq!(rep["confirmed_followups"], 5);
    assert_eq!(rep["resolved_before_merge_count"], 1);
    assert_eq!(rep["closed_without_merge_count"], 1);
    assert_eq!(rep["main_regression_confirmed_count"], 1);
    assert_eq!(rep["merged_after_fix_count"], 1);
    assert_eq!(rep["merged_unchanged_count"], 1);
    assert_eq!(rep["legacy_followup_count"], 0);
    // Primary repo: active enforcement credits causal early interception.
    assert_eq!(rep["observation_basis"]["kind"], "active_enforcement");
    assert_eq!(rep["classified_followup_count"], 5);
    assert_eq!(rep["predicted_hits"], 4);
    assert_eq!(rep["false_positives"], 1);
    assert!((rep["prediction_hit_rate"].as_f64().unwrap() - 0.8).abs() < 1e-9);
    assert!((rep["prediction_hit_rate_all_followups"].as_f64().unwrap() - 0.8).abs() < 1e-9);
    assert_eq!(rep["observed_pre_merge_resolution_count"], 2);
    assert!((rep["observed_pre_merge_resolution_rate"].as_f64().unwrap() - 0.4).abs() < 1e-9);
    assert_eq!(rep["early_interception_count"], 2);
    assert!((rep["early_interception_rate"].as_f64().unwrap() - 0.4).abs() < 1e-9);

    let ledger = rep["drift_ledger"].as_array().unwrap();
    let outcome_of = |num: i64| -> String {
        ledger.iter().find(|r| r["pr_number"] == num).unwrap()["outcome_kind"]["kind"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(outcome_of(n_peer), "conflict_resolved");
    assert_eq!(outcome_of(n_close), "closed_without_merge");
    assert_eq!(outcome_of(n_reg), "main_regression_confirmed");
    assert_eq!(outcome_of(n_fix), "merged_after_fix");
    assert_eq!(outcome_of(n_fp), "merged_unchanged");

    // Verify `graft shadow report` CLI compact human output renders active basis.
    let graft_cli = graftd_bin().with_file_name("graft");
    let cli_out = Command::new(&graft_cli)
        .args([
            "shadow",
            "report",
            "acme/i37",
            "--server",
            &format!("http://{addr}"),
            "--token",
            &tokens.reader,
        ])
        .output()
        .expect("run graft shadow report");
    assert!(
        cli_out.status.success(),
        "graft shadow report failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&cli_out.stdout);
    assert!(
        stdout.contains("observation basis: active_enforcement"),
        "CLI output missing active basis: {stdout}"
    );
    assert!(
        stdout.contains(
            "prediction hit rate (classified): 80.0% (hits=4 false_positives=1 classified=5/5 legacy=0 all_followups=80.0%)"
        ),
        "CLI output missing hit rate: {stdout}"
    );
    assert!(
        stdout.contains("observed pre-merge resolution: 40.0% (2/5)"),
        "CLI output missing observed pre-merge resolution: {stdout}"
    );
    assert!(
        stdout.contains("causal early interception: 40.0% (2/5)"),
        "CLI output missing active interception line: {stdout}"
    );

    // Switch repo to shadow_read_only: passive observation MUST NOT claim causal
    // early interception (0/5), while preserving observational pre-merge correlation.
    let (patch_code, patch_body) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/i37",
        Some(&tokens.admin),
        Some(&json!({"mode": "shadow_read_only"})),
    );
    assert_eq!(patch_code, 200, "switch to shadow_read_only: {patch_body}");
    let (ro_code, ro_rep) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/i37/shadow/report",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(ro_code, 200, "passive shadow report: {ro_rep}");
    assert_eq!(
        ro_rep["observation_basis"]["kind"],
        "passive_shadow_correlation"
    );
    assert_eq!(ro_rep["observed_pre_merge_resolution_count"], 2);
    assert!(
        (ro_rep["observed_pre_merge_resolution_rate"]
            .as_f64()
            .unwrap()
            - 0.4)
            .abs()
            < 1e-9
    );
    assert_eq!(ro_rep["early_interception_count"], 0);
    assert_eq!(ro_rep["early_interception_rate"].as_f64().unwrap(), 0.0);

    let cli_ro = Command::new(&graft_cli)
        .args([
            "shadow",
            "report",
            "acme/i37",
            "--server",
            &format!("http://{addr}"),
            "--token",
            &tokens.reader,
        ])
        .output()
        .expect("run graft shadow report (passive)");
    assert!(cli_ro.status.success());
    let ro_stdout = String::from_utf8_lossy(&cli_ro.stdout);
    assert!(
        ro_stdout.contains(
            "observation basis: passive_shadow_correlation (read-only; no causal interception)"
        ),
        "CLI passive output missing observation basis: {ro_stdout}"
    );
    assert!(
        ro_stdout.contains("causal early interception: 0.0% (0/5, passive shadow)"),
        "CLI passive output missing zero causal interception: {ro_stdout}"
    );
}

#[test]
fn test_issue36_persona_code_host_adapter_full_contract() {
    let scratch = ScratchDir::new("i36");
    let tokens = TokenSet {
        reader: "w6-i36-reader-0001".into(),
        writer: "w6-i36-writer-0002".into(),
        maintainer: "w6-i36-maint-0003".into(),
        admin: "w6-i36-admin-0004".into(),
    };
    let (addr, _guard, _data_dir) = spawn_strict(&scratch, &tokens);

    // Repo A: primary repo with required check `unit` configured in .graft/policy.json.
    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "p36",
        json!({"mode": "primary", "default_branch": "main"}),
    );
    // Repo B: shadow_read_only repo — every Persona write route MUST return 403.
    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "ro36",
        json!({"mode": "shadow_read_only", "default_branch": "main"}),
    );

    let maint_remote = auth_url(addr, "acme", "p36", &tokens.maintainer);
    let remote = auth_url(addr, "acme", "p36", &tokens.writer);
    let work = init_work(&scratch.path().join("work"));
    fs::create_dir_all(work.join(".graft")).unwrap();
    fs::write(
        work.join(".graft/policy.json"),
        r#"{"required_checks":["unit"]}"#,
    )
    .unwrap();
    fs::write(work.join("app.txt"), "v1\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "init with required check"]);
    let base_sha = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["remote", "add", "origin", &remote]);
    git_ok(&work, &["push", &maint_remote, "main:refs/heads/main"]);

    // Push a feature branch directly to refs/heads/feat/persona-demo (note: push creates PR #1,
    // and we also exercise explicit POST /api/v1/persona/repos/acme/p36/pulls on a second branch).
    git_ok(&work, &["checkout", "-b", "feat/adapter", &base_sha]);
    fs::write(work.join("adapter.txt"), "hello adapter\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "add adapter"]);
    let head_sha = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "origin", "feat/adapter"]);

    // 1) POST /api/v1/persona/repos/acme/p36/pulls creates/evaluates PR with structured merge_proof & delivery_gate.
    let (cr_code, cr) = api_json(
        addr,
        "POST",
        "/api/v1/persona/repos/acme/p36/pulls",
        Some(&tokens.writer),
        Some(&json!({
            "title": "feat: persona code-host adapter",
            "head": "feat/adapter",
            "base": "main",
        })),
    );
    assert_eq!(cr_code, 201, "persona create pull: {cr}");
    let pr_num = cr["number"].as_str().unwrap().to_string();
    assert_eq!(cr["state"], "open");
    assert_eq!(cr["mergeable"], "clean");
    assert_ne!(cr["mergeable"], "UNKNOWN");
    assert_eq!(cr["ci_state"], "pending");
    assert_eq!(cr["delivery_gate"]["kind"], "pending");
    assert_eq!(cr["merge_proof"]["base_oid"], base_sha);
    assert_eq!(cr["merge_proof"]["head_oid"], head_sha);
    assert!(
        !cr["merge_proof"]["merge_tree_oid"]
            .as_str()
            .unwrap()
            .is_empty(),
        "clean PR must carry merge_tree_oid in merge_proof: {cr}"
    );
    let policy_hash = cr["merge_proof"]["policy_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!policy_hash.is_empty());

    // 2) GET /pulls?state=open|closed|bad + RepoMode shadow_read_only write guardrails (403).
    let (lo_code, lo) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/acme/p36/pulls?state=open",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lo_code, 200);
    assert!(!lo.as_array().unwrap().is_empty());

    let (lc_code, lc) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/acme/p36/pulls?state=closed",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lc_code, 200);
    assert_eq!(lc.as_array().unwrap().len(), 0);

    let (lb_code, _) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/acme/p36/pulls?state=bogus",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lb_code, 400);

    let (ro_create, _) = api_json(
        addr,
        "POST",
        "/api/v1/persona/repos/acme/ro36/pulls",
        Some(&tokens.writer),
        Some(&json!({"title": "blocked", "head": "feat/x"})),
    );
    assert_eq!(
        ro_create, 403,
        "shadow_read_only must reject persona POST /pulls"
    );

    let (ro_comment, _) = api_json(
        addr,
        "POST",
        "/api/v1/persona/repos/acme/ro36/pulls/1/comments",
        Some(&tokens.writer),
        Some(&json!({"body": "blocked"})),
    );
    assert_eq!(
        ro_comment, 403,
        "shadow_read_only must reject persona POST /comments"
    );

    let (ro_merge, _) = api_json(
        addr,
        "PUT",
        "/api/v1/persona/repos/acme/ro36/pulls/1/merge",
        Some(&tokens.maintainer),
        Some(&json!({"merge_method": "squash"})),
    );
    assert_eq!(
        ro_merge, 403,
        "shadow_read_only must reject persona PUT /merge"
    );

    // 3) POST & GET /pulls/{n}/comments with server-bound author identity.
    let (cm_code, cm) = api_json(
        addr,
        "POST",
        &format!("/api/v1/persona/repos/acme/p36/pulls/{pr_num}/comments"),
        Some(&tokens.writer),
        Some(&json!({"body": "ready once unit passes"})),
    );
    assert_eq!(cm_code, 201, "persona comment: {cm}");
    let (cl_code, cl) = api_json(
        addr,
        "GET",
        &format!("/api/v1/persona/repos/acme/p36/pulls/{pr_num}/comments"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(cl_code, 200);
    assert_eq!(cl.as_array().unwrap().len(), 1);
    assert_eq!(cl[0]["body"], "ready once unit passes");

    // 4) RBAC & gate enforcement on merge: Writer -> 403; Maintainer before check -> 412/409.
    let (wm_code, _) = api_json(
        addr,
        "PUT",
        &format!("/api/v1/persona/repos/acme/p36/pulls/{pr_num}/merge"),
        Some(&tokens.writer),
        Some(&json!({"merge_method": "squash"})),
    );
    assert_eq!(wm_code, 403, "Writer must be forbidden from Persona merge");

    let (gm_code, _) = api_json(
        addr,
        "POST",
        &format!("/api/v1/persona/repos/acme/p36/pulls/{pr_num}/merge"),
        Some(&tokens.maintainer),
        Some(&json!({"merge_method": "squash"})),
    );
    assert!(
        gm_code == 412 || gm_code == 409,
        "missing required check must block Persona merge, got {gm_code}"
    );

    // Record exact-triple passing attestation -> delivery_gate flips to Ready + exact_attestations populated.
    let (att_code, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p36/attestations",
        Some(&tokens.maintainer),
        Some(&json!({
            "check_id": "unit",
            "base_oid": base_sha,
            "head_oid": head_sha,
            "verdict": "pass",
            "policy_hash": policy_hash,
            "summary": "all unit tests green",
        })),
    );
    assert_eq!(att_code, 201);

    let (g2_code, g2) = api_json(
        addr,
        "GET",
        &format!("/api/v1/persona/repos/acme/p36/pulls/{pr_num}"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(g2_code, 200);
    assert_eq!(g2["ci_state"], "passed");
    assert_eq!(g2["delivery_gate"]["kind"], "ready");
    assert_eq!(
        g2["merge_proof"]["exact_attestations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        g2["merge_proof"]["exact_attestations"][0]["check_id"],
        "unit"
    );

    // 5) Gate-controlled merge via POST /api/v1/persona/repos/acme/p36/pulls/{n}/merge succeeds
    //    AND preserves exact merge_proof base_oid + exact_attestations after target tip moves (Defect 1).
    let (ok_m_code, ok_m) = api_json(
        addr,
        "POST",
        &format!("/api/v1/persona/repos/acme/p36/pulls/{pr_num}/merge"),
        Some(&tokens.maintainer),
        Some(&json!({"merge_method": "squash"})),
    );
    assert_eq!(ok_m_code, 200, "persona merge failed: {ok_m}");
    assert_eq!(ok_m["merged"], true);
    assert_eq!(ok_m["pr"]["state"], "merged");
    assert_eq!(ok_m["pr"]["delivery_gate"]["kind"], "merged");
    assert_eq!(ok_m["pr"]["ci_state"], "passed");
    assert_eq!(ok_m["pr"]["merge_proof"]["base_oid"], base_sha);
    assert_eq!(
        ok_m["pr"]["merge_proof"]["exact_attestations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!ok_m["sha"].as_str().unwrap().is_empty());

    // Re-fetching merged PR still preserves authorizing base_oid and exact_attestations.
    let (gm_after_code, gm_after) = api_json(
        addr,
        "GET",
        &format!("/api/v1/persona/repos/acme/p36/pulls/{pr_num}"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(gm_after_code, 200);
    assert_eq!(gm_after["merge_proof"]["base_oid"], base_sha);
    assert_eq!(
        gm_after["merge_proof"]["exact_attestations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(gm_after["ci_state"], "passed");

    // 5b) Nonexistent target branch must NEVER report clean/ready (Defect 2).
    let (ghost_code, ghost) = api_json(
        addr,
        "POST",
        "/api/v1/persona/repos/acme/p36/pulls",
        Some(&tokens.writer),
        Some(&json!({
            "title": "targeting nonexistent branch",
            "head": "feat/adapter",
            "base": "ghost-branch",
        })),
    );
    assert_eq!(ghost_code, 201, "ghost target create: {ghost}");
    assert_eq!(ghost["mergeable"], "unchecked");
    assert_eq!(ghost["delivery_gate"]["kind"], "blocked");
    assert!(
        ghost["delivery_gate"]["reason"]
            .as_str()
            .unwrap()
            .contains("ghost-branch")
    );

    // 5c) Hidden/internal/malformed refs must be rejected with 400 (Defect 3).
    for bad_payload in [
        json!({"title": "bad1", "head": "refs/heads/evidence/secret"}),
        json!({"title": "bad2", "head": "refs/pull/1/head"}),
        json!({"title": "bad3", "head": "refs/graft/internal"}),
        json!({"title": "bad4", "head": "feat~1"}),
        json!({"title": "bad5", "head": "feat\u{0000}nul"}),
        json!({"title": "bad6", "head": "feat/adapter", "base": "evidence/hidden"}),
    ] {
        let (bad_code, _) = api_json(
            addr,
            "POST",
            "/api/v1/persona/repos/acme/p36/pulls",
            Some(&tokens.writer),
            Some(&bad_payload),
        );
        assert_eq!(
            bad_code, 400,
            "must reject hidden/invalid ref: {bad_payload}"
        );
    }

    // 6) GET /api/v1/persona/repos/acme/p36/events SSE replay returns real events.
    let mut sse = TcpStream::connect(addr).unwrap();
    sse.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let sse_req = format!(
        "GET /api/v1/persona/repos/acme/p36/events?since=0 HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nAccept: text/event-stream\r\n\r\n",
        tokens.reader
    );
    sse.write_all(sse_req.as_bytes()).unwrap();
    let mut sse_txt = String::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        match sse.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                sse_txt.push_str(&String::from_utf8_lossy(&chunk[..n]));
                if sse_txt.contains(": connected to acme/p36")
                    && sse_txt.contains("event: comment.created")
                    && sse_txt.contains("event: attestation.recorded")
                {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        sse_txt.starts_with("HTTP/1.1 200 ") && sse_txt.contains("text/event-stream"),
        "persona SSE failed: {sse_txt}"
    );
    assert!(
        sse_txt.contains(": connected to acme/p36")
            && sse_txt.contains("event: comment.created")
            && sse_txt.contains("event: attestation.recorded"),
        "persona SSE missing connected/replay events: {sse_txt}"
    );
}

struct ShadowMockState {
    open_prs: Mutex<Vec<Value>>,
    pr_details: Mutex<HashMap<i64, Value>>,
}

struct ShadowMockServer {
    addr: SocketAddr,
    state: Arc<ShadowMockState>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ShadowMockServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(ShadowMockState {
            open_prs: Mutex::new(Vec::new()),
            pr_details: Mutex::new(HashMap::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let st_t = state.clone();
        let stop_t = stop.clone();
        let handle = thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        let req = String::from_utf8_lossy(&buf[..n]);
                        let target = req
                            .lines()
                            .next()
                            .and_then(|l| l.split_whitespace().nth(1))
                            .unwrap_or("/");
                        let path = target.split('?').next().unwrap_or(target);
                        let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
                        let resp = if segs == ["repos", "acme", "s1", "pulls"] {
                            let body = serde_json::to_vec(&*st_t.open_prs.lock().unwrap()).unwrap();
                            http_response(200, &body)
                        } else if segs.len() == 5
                            && segs[0..4] == ["repos", "acme", "s1", "pulls"]
                            && let Ok(num) = segs[4].parse::<i64>()
                            && let Some(detail) = st_t.pr_details.lock().unwrap().get(&num)
                        {
                            http_response(200, &serde_json::to_vec(detail).unwrap())
                        } else {
                            http_response(404, b"{\"message\":\"not found\"}")
                        };
                        let _ = stream.write_all(&resp);
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

impl Drop for ShadowMockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn mock_gh_pr_json(
    num: i64,
    branch: &str,
    sha: &str,
    merged_at: Option<&str>,
    merge_sha: Option<&str>,
) -> Value {
    json!({
        "number": num,
        "title": format!("PR {num}"),
        "draft": false,
        "html_url": format!("http://example.test/acme/s1/pull/{num}"),
        "updated_at": "2026-12-27T12:00:00Z",
        "user": {"login": "bot"},
        "head": {"ref": branch, "sha": sha},
        "base": {"ref": "main", "sha": ""},
        "merged_at": merged_at,
        "merge_commit_sha": merge_sha,
    })
}

fn push_shadow_pr_branch(
    work: &Path,
    base: &str,
    branch: &str,
    file: &str,
    body: &str,
    pr_num: Option<i64>,
) -> String {
    git_ok(work, &["checkout", "-B", branch, base]);
    fs::write(work.join(file), body).unwrap();
    git_ok(work, &["add", file]);
    git_ok(work, &["commit", "-m", branch]);
    let sha = git_ok(work, &["rev-parse", "HEAD"]);
    git_ok(work, &["push", "up", &format!("HEAD:refs/heads/{branch}")]);
    if let Some(n) = pr_num {
        git_ok(work, &["push", "up", &format!("HEAD:refs/pull/{n}/head")]);
    }
    sha
}

#[test]
fn test_shadow_reconcile_merged_vs_closed_and_budget_alert_isolation() {
    let scratch = ScratchDir::new("shadow-truth");
    let tokens = TokenSet {
        reader: "st-reader-0001".into(),
        writer: "st-writer-0002".into(),
        maintainer: "st-maint-0003".into(),
        admin: "st-admin-0004".into(),
    };
    let (addr, _guard, _data_dir) = spawn_strict(&scratch, &tokens);
    let mock = ShadowMockServer::start();

    let upstream = scratch.path().join("upstream.git");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(
        scratch.path(),
        &["init", "--bare", "-b", "main", upstream.to_str().unwrap()],
    );
    let work = init_work(&scratch.path().join("work"));
    git_ok(&work, &["remote", "add", "up", upstream.to_str().unwrap()]);
    fs::write(work.join("shared.txt"), "base\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "base"]);
    let base_sha = git_ok(&work, &["rev-parse", "HEAD"]);
    fs::write(work.join("shared.txt"), "main v2\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "main v2"]);
    let main_v2 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "up", "main"]);

    let sha10 = push_shadow_pr_branch(
        &work,
        &base_sha,
        "feat/p10",
        "shared.txt",
        "p10\n",
        Some(10),
    );
    let sha11 = push_shadow_pr_branch(
        &work,
        &base_sha,
        "feat/p11",
        "shared.txt",
        "p11\n",
        Some(11),
    );
    let sha12 = push_shadow_pr_branch(
        &work,
        &base_sha,
        "feat/p12",
        "shared.txt",
        "p12\n",
        Some(12),
    );
    let sha14 = push_shadow_pr_branch(
        &work,
        &base_sha,
        "feat/p14-evicted",
        "shared.txt",
        "p14\n",
        Some(14),
    );
    let sha11_fixed = push_shadow_pr_branch(
        &work,
        &main_v2,
        "feat/p11-fix",
        "shared.txt",
        "fixed\n",
        None,
    );

    git_ok(&work, &["checkout", "-B", "feat/p13-budget", &main_v2]);
    for i in 0..52 {
        fs::write(work.join(format!("b_{i:02}.txt")), "ok\n").unwrap();
    }
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "budget clean"]);
    let sha13 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "up", "HEAD:refs/heads/feat/p13-budget"]);
    git_ok(&work, &["push", "up", "HEAD:refs/pull/13/head"]);

    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "s1",
        json!({
            "mode": "shadow_read_only",
            "default_branch": "main",
            "upstream_url": upstream.to_str().unwrap(),
            "github_repo": "acme/s1",
            "github_api_base": mock.url(),
        }),
    );
    let pr13 = mock_gh_pr_json(13, "feat/p13-budget", &sha13, None, None);
    *mock.state.open_prs.lock().unwrap() = vec![
        mock_gh_pr_json(10, "feat/p10", &sha10, None, None),
        mock_gh_pr_json(11, "feat/p11", &sha11, None, None),
        mock_gh_pr_json(12, "feat/p12", &sha12, None, None),
        mock_gh_pr_json(14, "feat/p14-evicted", &sha14, None, None),
        pr13.clone(),
    ];
    let (s1_code, s1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/s1/shadow/sync",
        Some(&tokens.writer),
        Some(&json!({"github_repo": "acme/s1"})),
    );
    assert_eq!(s1_code, 200, "tick 1 failed: {s1}");
    let alerts_s1 = s1["drift_alerts"].as_array().unwrap();
    assert!(
        alerts_s1
            .iter()
            .any(|v| v.as_str().unwrap_or("").starts_with("Budget alert:")),
        "repo budget alert must remain in status.drift_alerts: {s1}"
    );

    let mut details = mock.state.pr_details.lock().unwrap();
    details.insert(
        10,
        mock_gh_pr_json(
            10,
            "feat/p10",
            &sha10,
            Some("2026-12-27T12:01:00Z"),
            Some(&main_v2),
        ),
    );
    details.insert(
        11,
        mock_gh_pr_json(
            11,
            "feat/p11",
            &sha11_fixed,
            Some("2026-12-27T12:01:00Z"),
            Some(&main_v2),
        ),
    );
    details.insert(12, mock_gh_pr_json(12, "feat/p12", &sha12, None, None));
    let mut pr14_detail = mock_gh_pr_json(14, "feat/p14-evicted", &sha14, None, None);
    pr14_detail["state"] = json!("open");
    details.insert(14, pr14_detail);
    drop(details);
    *mock.state.open_prs.lock().unwrap() = vec![pr13];

    let (s2_code, s2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/s1/shadow/sync",
        Some(&tokens.writer),
        Some(&json!({"github_repo": "acme/s1"})),
    );
    assert_eq!(s2_code, 200, "tick 2 failed: {s2}");
    let (_, p10) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/s1/pulls/10",
        Some(&tokens.reader),
        None,
    );
    let (_, p11) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/s1/pulls/11",
        Some(&tokens.reader),
        None,
    );
    let (_, p12) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/s1/pulls/12",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(p10["change"]["state"], "merged", "p10: {p10}");
    assert_eq!(p11["change"]["state"], "merged", "p11: {p11}");
    assert_eq!(p12["change"]["state"], "closed", "p12: {p12}");
    let (p14_code, p14) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/s1/pulls/14",
        Some(&tokens.reader),
        None,
    );
    assert_ne!(
        p14["change"]["state"], "closed",
        "window-evicted open PR must never be marked closed (code={p14_code}): {p14}"
    );
    assert_eq!(
        p14_code, 404,
        "evicted open PR should be dropped cleanly: {p14}"
    );

    let (r_code, rep) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/s1/shadow/report",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(r_code, 200, "shadow report: {rep}");
    assert_eq!(
        rep["total_alerted_prs"], 4,
        "tick 1 alerted [10,11,12,14]; clean budget PR #13 must not enter alerted_prs: {rep}"
    );
    assert_eq!(
        rep["confirmed_followups"], 3,
        "window-evicted open PR #14 must not enter drift_ledger: {rep}"
    );
    assert!(
        !rep["drift_ledger"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["pr_number"] == 14),
        "window-evicted open PR #14 must not emit drift record: {rep}"
    );
    assert_eq!(rep["merged_unchanged_count"], 1, "report: {rep}");
    assert_eq!(rep["merged_after_fix_count"], 1, "report: {rep}");
    assert_eq!(rep["closed_without_merge_count"], 1, "report: {rep}");
    assert_eq!(rep["predicted_hits"], 2, "report: {rep}");
    assert_eq!(rep["false_positives"], 1, "report: {rep}");
    assert!(
        (rep["prediction_hit_rate"].as_f64().unwrap() - (2.0 / 3.0)).abs() < 1e-9,
        "hit rate: {rep}"
    );
}

#[test]
fn test_maintain_prunes_shallow_cruft_and_heals_bundle_lock() {
    let scratch = ScratchDir::new("shallow-cruft");
    let tokens = TokenSet {
        reader: "sc-reader-0001".into(),
        writer: "sc-writer-0002".into(),
        maintainer: "sc-maint-0003".into(),
        admin: "sc-admin-0004".into(),
    };
    let addr = free_addr();
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let tokens_file = tokens.write_tokens_file(scratch.path());
    let log = scratch.path().join("graftd.log");
    let log_file = fs::File::create(&log).unwrap();
    let child = Command::new(graftd_bin())
        .args([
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
        ])
        .env_remove("GRAFT_AUTH_MODE")
        .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
        .env("GRAFT_ODB_CRUFT_THRESHOLD_MIB", "0")
        .env("GRAFT_ODB_CRUFT_EXPIRATION", "now")
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .unwrap();
    let mut guard = DaemonGuard { child };
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
            break;
        }
        assert!(
            guard.child.try_wait().unwrap().is_none(),
            "graftd exited early"
        );
        thread::sleep(Duration::from_millis(25));
    }

    let upstream = scratch.path().join("upstream.git");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(
        scratch.path(),
        &["init", "--bare", "-b", "main", upstream.to_str().unwrap()],
    );
    let work = init_work(&scratch.path().join("work"));
    git_ok(&work, &["remote", "add", "up", upstream.to_str().unwrap()]);
    fs::write(work.join("a.txt"), "1\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "c1"]);
    fs::write(work.join("a.txt"), "2\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "c2"]);
    git_ok(&work, &["push", "up", "main"]);

    // Seed a 2 MiB pseudo-random (incompressible) blob on a temporary PR branch.
    let mut blob = vec![0u8; 2 * 1024 * 1024];
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    for b in &mut blob {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        *b = (seed >> 33) as u8;
    }
    git_ok(&work, &["checkout", "-b", "tmpb"]);
    fs::write(work.join("big.bin"), &blob).unwrap();
    git_ok(&work, &["add", "big.bin"]);
    git_ok(&work, &["commit", "-m", "big"]);
    git_ok(&work, &["push", "up", "tmpb"]);

    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "cruft",
        json!({
            "mode": "shadow_read_only",
            "default_branch": "main",
            "upstream_url": upstream.to_str().unwrap(),
        }),
    );
    let bare = bare_repo(&data_dir, "acme", "cruft");
    let up_url = format!("file://{}", upstream.display());
    bare_ok(
        &bare,
        &[
            "fetch",
            "--depth=1",
            &up_url,
            "+refs/heads/main:refs/heads/main",
        ],
    );
    bare_ok(
        &bare,
        &[
            "fetch",
            "--depth=1",
            &up_url,
            "+refs/heads/tmpb:refs/graft/upstream-pr/99",
        ],
    );
    bare_ok(&bare, &["repack", "-a", "-d"]);
    bare_ok(&bare, &["update-ref", "-d", "refs/graft/upstream-pr/99"]);
    let before_sz: u64 = bare_ok(&bare, &["count-objects", "-v"])
        .lines()
        .find_map(|l| l.strip_prefix("size-pack: ").and_then(|v| v.parse().ok()))
        .unwrap_or(0);
    assert!(
        before_sz >= 1024,
        "expected >=1 MiB packed before cruft expire, got {before_sz}"
    );

    let bdir = data_dir.join("dp-repos/acme/cruft/bundles");
    fs::create_dir_all(&bdir).unwrap();
    let stale_lock = bdir.join("base.bundle.tmp.lock");
    fs::write(&stale_lock, b"stale").unwrap();

    let (m_code, m_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/cruft/maintenance",
        Some(&tokens.maintainer),
        Some(&json!({"refresh_bundle": true})),
    );
    assert_eq!(m_code, 200, "maintain failed: {m_body}");
    assert!(
        !stale_lock.exists(),
        "stale base.bundle.tmp.lock must be cleared"
    );
    assert!(
        m_body["bundle_bytes"].as_i64().unwrap_or(0) > 0,
        "bundle_bytes: {m_body}"
    );
    let after_sz: u64 = bare_ok(&bare, &["count-objects", "-v"])
        .lines()
        .find_map(|l| l.strip_prefix("size-pack: ").and_then(|v| v.parse().ok()))
        .unwrap_or(u64::MAX);
    assert!(
        after_sz < 256,
        "expected shallow pack to shrink <256 KiB, got {after_sz}"
    );
    assert!(
        bare_git(&bare, &["fsck", "--connectivity-only"])
            .status
            .success()
    );

    git_ok(&work, &["checkout", "main"]);
    fs::write(work.join("a.txt"), "3\n").unwrap();
    git_ok(&work, &["add", "a.txt"]);
    git_ok(&work, &["commit", "-m", "c3"]);
    git_ok(&work, &["push", "up", "main"]);
    assert!(
        bare_git(
            &bare,
            &[
                "fetch",
                "--depth=1",
                &up_url,
                "+refs/heads/main:refs/heads/main"
            ]
        )
        .status
        .success(),
        "subsequent shallow fetch must succeed"
    );
}

#[test]
fn test_shadow_read_through_pull_on_miss_and_public_bundle_access() {
    let scratch = ScratchDir::new("read-through-bundle");
    let tokens = TokenSet {
        reader: "w4-rt-reader-0001".into(),
        writer: "w4-rt-writer-0002".into(),
        maintainer: "w4-rt-maint-0003".into(),
        admin: "w4-rt-admin-0004".into(),
    };
    let (addr, _daemon, _data_dir) = spawn_strict(&scratch, &tokens);

    let upstream = scratch.path().join("upstream.git");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(
        scratch.path(),
        &["init", "--bare", "-b", "main", upstream.to_str().unwrap()],
    );
    git_ok(
        &upstream,
        &["config", "uploadpack.allowAnySHA1InWant", "true"],
    );

    let work = init_work(&scratch.path().join("work"));
    git_ok(&work, &["remote", "add", "up", upstream.to_str().unwrap()]);
    fs::write(work.join("a.txt"), "v1\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "c1"]);
    git_ok(&work, &["push", "up", "main"]);

    let up_url = format!("file://{}", upstream.display());
    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "rt",
        json!({
            "mode": "shadow_read_only",
            "default_branch": "main",
            "upstream_url": up_url,
        }),
    );

    // Seed initial mirror + static bundle.
    let (s_code, s_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/rt/shadow/sync",
        Some(&tokens.maintainer),
        Some(&json!({})),
    );
    assert_eq!(s_code, 200, "initial shadow sync failed: {s_body}");
    let (m_code, m_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/rt/maintenance",
        Some(&tokens.maintainer),
        Some(&json!({"refresh_bundle": true})),
    );
    assert_eq!(m_code, 200, "maintenance bundle build failed: {m_body}");

    // 1. Push brand-new synthetic PR merge commit & fresh main commit to upstream
    // WITHOUT triggering shadow/sync on graftd.
    git_ok(&work, &["checkout", "-b", "pr-42"]);
    fs::write(work.join("pr42.txt"), "synthetic merge\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "pr42 merge"]);
    let pr_merge_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "up", "HEAD:refs/pull/42/merge"]);

    git_ok(&work, &["checkout", "main"]);
    fs::write(work.join("a.txt"), "v2\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "c2"]);
    let c2_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "up", "main"]);

    // Also push a hidden artifact ref that must NOT be exposed by read-through.
    git_ok(&work, &["push", "up", "HEAD:refs/heads/artifacts/secret"]);

    // Client fetches directly from graftd: read-through pulls both on demand!
    let client = init_work(&scratch.path().join("client"));
    let graft_url = auth_url(addr, "acme", "rt", &tokens.reader);
    git_ok(&client, &["fetch", &graft_url, "refs/pull/42/merge"]);
    assert_eq!(git_ok(&client, &["rev-parse", "FETCH_HEAD"]), pr_merge_oid);

    git_ok(&client, &["fetch", &graft_url, &c2_oid]);
    assert_eq!(git_ok(&client, &["rev-parse", "FETCH_HEAD"]), c2_oid);

    // Ensure on-demand pin refs stay hidden from default ls-remote.
    let advertised = git_ok(&client, &["ls-remote", &graft_url]);
    assert!(
        !advertised.contains("refs/graft/ondemand/"),
        "internal on-demand pins must stay hidden: {advertised}"
    );

    let hidden_out = git_cmd(
        &client,
        &["fetch", &graft_url, "refs/heads/artifacts/secret"],
    );
    assert!(
        !hidden_out.status.success(),
        "hidden artifact ref must not be fetched via default read-through view"
    );

    // 2. Public bundle access: fail-closed by default, maintainer-gated,
    // serves static bundles unauthenticated without opening git-upload-pack.
    let (b0_code, _, _) = http_call(addr, "GET", "/acme/rt/bundles/list", &[], None, &[]).unwrap();
    assert_eq!(b0_code, 401, "bundle list must fail closed by default");

    let (w_code, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/rt",
        Some(&tokens.writer),
        Some(&json!({"bundle_access": {"kind": "public_read"}})),
    );
    assert_eq!(w_code, 403, "write role must not enable public_bundle_read");

    let (p_code, p_body) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/rt",
        Some(&tokens.maintainer),
        Some(&json!({"bundle_access": {"kind": "public_read"}})),
    );
    assert_eq!(p_code, 200, "maintainer patch failed: {p_body}");

    let (b1_code, _, b1_raw) =
        http_call(addr, "GET", "/acme/rt/bundles/list", &[], None, &[]).unwrap();
    assert_eq!(
        b1_code, 200,
        "public bundle list must succeed unauthenticated"
    );
    assert!(String::from_utf8_lossy(&b1_raw).contains("base.bundle"));

    let (b2_code, _, b2_raw) =
        http_call(addr, "GET", "/acme/rt/bundles/base.bundle", &[], None, &[]).unwrap();
    assert_eq!(
        b2_code, 200,
        "public base.bundle must succeed unauthenticated"
    );
    assert!(!b2_raw.is_empty());

    // Real `git clone --bundle-uri=...` succeeds unauthenticated against upstream.
    let bundle_clone = scratch.path().join("bundle-clone");
    let bundle_list_url = format!("http://127.0.0.1:{}/acme/rt/bundles/list", addr.port());
    git_ok(
        scratch.path(),
        &[
            "clone",
            &format!("--bundle-uri={bundle_list_url}"),
            &up_url,
            bundle_clone.to_str().unwrap(),
        ],
    );
    assert_eq!(git_ok(&bundle_clone, &["rev-parse", "HEAD"]), c2_oid);

    // Invalid credentials must still be rejected even on public bundles.
    let (bad_code, _, _) = http_call(
        addr,
        "GET",
        "/acme/rt/bundles/list",
        &[],
        Some("Bearer invalid-token"),
        &[],
    )
    .unwrap();
    assert_eq!(bad_code, 401, "invalid bearer token must still be rejected");

    // Normal Smart HTTP git-upload-pack remains strictly authenticated.
    let (git_code, _, _) = http_call(
        addr,
        "GET",
        "/acme/rt.git/info/refs?service=git-upload-pack",
        &[],
        None,
        &[],
    )
    .unwrap();
    assert_eq!(
        git_code, 401,
        "git-upload-pack must stay authenticated even when bundle_access is public_read"
    );

    // 3. Shallow mirror guard: unauthenticated public bundle-uri returns 409 Conflict
    // (avoiding unresolved-delta failures against full GitHub clones), while
    // authenticated internal runners cloning from Graft still get 200 OK.
    let bare = bare_repo(&_data_dir, "acme", "rt");
    fs::write(bare.join("shallow"), format!("{c2_oid}\n")).unwrap();
    let (sh_pub_code, _, _) =
        http_call(addr, "GET", "/acme/rt/bundles/list", &[], None, &[]).unwrap();
    assert_eq!(
        sh_pub_code, 409,
        "unauthenticated public bundle-uri must reject shallow mirrors with 409"
    );
    let auth_hdr = format!("Bearer {}", tokens.reader);
    let (sh_auth_code, _, _) = http_call(
        addr,
        "GET",
        "/acme/rt/bundles/list",
        &[],
        Some(&auth_hdr),
        &[],
    )
    .unwrap();
    assert_eq!(
        sh_auth_code, 200,
        "authenticated bundle-uri on shallow mirror must still succeed"
    );
}

#[test]
fn test_inbound_github_webhook_drives_subsecond_branch_and_pr_refresh() {
    let scratch = ScratchDir::new("gh-webhook-sync");
    let tokens = TokenSet {
        reader: "w5-wh-reader-0001".into(),
        writer: "w5-wh-writer-0002".into(),
        maintainer: "w5-wh-maint-0003".into(),
        admin: "w5-wh-admin-0004".into(),
    };
    let (addr, _daemon, _data_dir) = spawn_strict(&scratch, &tokens);

    let upstream = scratch.path().join("upstream.git");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(
        scratch.path(),
        &["init", "--bare", "-b", "main", upstream.to_str().unwrap()],
    );
    let work = init_work(&scratch.path().join("work"));
    git_ok(&work, &["remote", "add", "up", upstream.to_str().unwrap()]);
    fs::write(work.join("f.txt"), "v1\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "v1"]);
    let v1_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "up", "main"]);
    git_ok(&work, &["push", "up", "HEAD:refs/pull/42/head"]);
    git_ok(&work, &["push", "up", "HEAD:refs/pull/42/merge"]);

    let up_url = format!("file://{}", upstream.display());
    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "wh",
        json!({
            "mode": "shadow_read_only",
            "default_branch": "main",
            "upstream_url": up_url,
        }),
    );
    let (sc, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/wh/shadow/sync",
        Some(&tokens.maintainer),
        Some(&json!({})),
    );
    assert_eq!(sc, 200);

    // 1. Fail-closed when webhook secret is not configured.
    let (c_unconf, _, _) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/wh/shadow/webhook/github",
        &[("X-GitHub-Event", "ping")],
        None,
        b"{}",
    )
    .unwrap();
    assert_eq!(
        c_unconf, 403,
        "unconfigured webhook secret must fail closed"
    );

    // Writer cannot configure github_webhook_secret; Maintainer can, and GET redacts it.
    let secret = "super-secret-gh-hmac-key";
    let (c_wr, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/wh",
        Some(&tokens.writer),
        Some(&json!({"github_webhook_secret": secret})),
    );
    assert_eq!(c_wr, 403);
    let (c_mt, patch_body) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/acme/wh",
        Some(&tokens.maintainer),
        Some(&json!({"github_webhook_secret": secret})),
    );
    assert_eq!(c_mt, 200, "maintainer patch failed: {patch_body}");
    assert!(
        !patch_body.to_string().contains(secret),
        "PATCH response must redact github_webhook_secret"
    );
    let (c_get, get_body) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/wh",
        Some(&tokens.admin),
        None,
    );
    assert_eq!(c_get, 200);
    assert!(
        !get_body.to_string().contains(secret),
        "GET response must redact github_webhook_secret"
    );
    // P1-1: SSE event replay for repo.updated must redact github_webhook_secret.
    let mut sse = TcpStream::connect(addr).unwrap();
    sse.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let sse_req = format!(
        "GET /api/v1/repos/acme/wh/events?since=0 HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {}\r\nAccept: text/event-stream\r\n\r\n",
        tokens.reader
    );
    sse.write_all(sse_req.as_bytes()).unwrap();
    let mut sse_txt = String::new();
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        match sse.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                sse_txt.push_str(&String::from_utf8_lossy(&chunk[..n]));
                if sse_txt.contains("repo.updated") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(
        sse_txt.contains("repo.updated"),
        "expected repo.updated in SSE replay: {sse_txt}"
    );
    assert!(
        !sse_txt.contains(secret),
        "repo.updated SSE event must redact github_webhook_secret: {sse_txt}"
    );

    let sign = |payload: &[u8]| -> String {
        format!(
            "sha256={}",
            graft_cp::webhook::hmac_sha256_hex(secret.as_bytes(), payload)
        )
    };

    // 2. Wrong/missing HMAC signature -> 401; valid ping -> 200.
    let (c_bad, _, _) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/wh/shadow/webhook/github",
        &[
            ("X-GitHub-Event", "ping"),
            ("X-Hub-Signature-256", "sha256=deadbeef"),
        ],
        None,
        b"{}",
    )
    .unwrap();
    assert_eq!(c_bad, 401);

    let ping_sig = sign(b"{}");
    let (c_ping, _, _) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/wh/shadow/webhook/github",
        &[
            ("X-GitHub-Event", "ping"),
            ("X-Hub-Signature-256", ping_sig.as_str()),
        ],
        None,
        b"{}",
    )
    .unwrap();
    assert_eq!(c_ping, 200);

    // 3. Push c2 to upstream `main`, fire signed `push` webhook -> client
    // fetching by branch name (`main`, already existing locally at v1) sees c2 immediately!
    let client = init_work(&scratch.path().join("client"));
    let graft_url = auth_url(addr, "acme", "wh", &tokens.reader);
    git_ok(&client, &["fetch", &graft_url, "refs/heads/main"]);
    assert_eq!(git_ok(&client, &["rev-parse", "FETCH_HEAD"]), v1_oid);

    fs::write(work.join("f.txt"), "v2\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "v2"]);
    let v2_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "up", "main"]);

    let push_body = serde_json::to_vec(&json!({"ref": "refs/heads/main"})).unwrap();
    let push_sig = sign(&push_body);
    let (c_push, _, push_resp) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/wh/shadow/webhook/github",
        &[
            ("X-GitHub-Event", "push"),
            ("X-Hub-Signature-256", push_sig.as_str()),
        ],
        None,
        &push_body,
    )
    .unwrap();
    assert_eq!(
        c_push,
        200,
        "push webhook failed: {}",
        String::from_utf8_lossy(&push_resp)
    );
    git_ok(&client, &["fetch", &graft_url, "refs/heads/main"]);
    assert_eq!(git_ok(&client, &["rev-parse", "FETCH_HEAD"]), v2_oid);

    // 4. Force-push PR #42 merge ref, fire signed `pull_request` synchronize
    // webhook -> existing cached `refs/pull/42/merge` updates immediately!
    git_ok(&client, &["fetch", &graft_url, "refs/pull/42/merge"]);
    assert_eq!(git_ok(&client, &["rev-parse", "FETCH_HEAD"]), v1_oid);

    git_ok(&work, &["checkout", "-b", "pr42-v2"]);
    fs::write(work.join("pr.txt"), "force pushed\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "pr42 v2"]);
    let pr42_v2 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "-f", "up", "HEAD:refs/pull/42/head"]);
    git_ok(&work, &["push", "-f", "up", "HEAD:refs/pull/42/merge"]);

    let pr_body = serde_json::to_vec(&json!({"action": "synchronize", "number": 42})).unwrap();
    let pr_sig = sign(&pr_body);
    let (c_pr, _, pr_resp) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/wh/shadow/webhook/github",
        &[
            ("X-GitHub-Event", "pull_request"),
            ("X-GitHub-Delivery", "deliv-pr42-sync-1"),
            ("X-Hub-Signature-256", pr_sig.as_str()),
        ],
        None,
        &pr_body,
    )
    .unwrap();
    assert_eq!(
        c_pr,
        200,
        "pull_request webhook failed: {}",
        String::from_utf8_lossy(&pr_resp)
    );
    git_ok(&client, &["fetch", &graft_url, "refs/pull/42/merge"]);
    assert_eq!(git_ok(&client, &["rev-parse", "FETCH_HEAD"]), pr42_v2);

    // 5. Replaying the exact same X-GitHub-Delivery is deduplicated idempotently.
    let (c_dup, _, dup_resp) = http_call(
        addr,
        "POST",
        "/api/v1/repos/acme/wh/shadow/webhook/github",
        &[
            ("X-GitHub-Event", "pull_request"),
            ("X-GitHub-Delivery", "deliv-pr42-sync-1"),
            ("X-Hub-Signature-256", pr_sig.as_str()),
        ],
        None,
        &pr_body,
    )
    .unwrap();
    assert_eq!(c_dup, 200);
    assert!(
        String::from_utf8_lossy(&dup_resp).contains("duplicate_delivery_ignored"),
        "expected duplicate_delivery_ignored: {}",
        String::from_utf8_lossy(&dup_resp)
    );

    // 6. All-failed targeted pull_request fetch (non-existent PR) must NOT return fake 200,
    // and retrying the same failed X-GitHub-Delivery must NOT be swallowed as a duplicate!
    let bad_pr_body =
        serde_json::to_vec(&json!({"action": "synchronize", "number": 999999})).unwrap();
    let bad_pr_sig = sign(&bad_pr_body);
    for attempt in 0..2 {
        let (c_bad_pr, _, _) = http_call(
            addr,
            "POST",
            "/api/v1/repos/acme/wh/shadow/webhook/github",
            &[
                ("X-GitHub-Event", "pull_request"),
                ("X-GitHub-Delivery", "deliv-pr999999-missing"),
                ("X-Hub-Signature-256", bad_pr_sig.as_str()),
            ],
            None,
            &bad_pr_body,
        )
        .unwrap();
        assert!(
            c_bad_pr >= 500,
            "attempt {attempt}: all-failed targeted webhook must not report 200 ok: got {c_bad_pr}"
        );
    }
}

#[test]
fn test_phase2_train_plan_bisect_drift_check_and_persona_pulls_pagination() {
    let scratch = ScratchDir::new("phase2-train-plan");
    let tokens = TokenSet {
        reader: "w6-p2-reader-0001".into(),
        writer: "w6-p2-writer-0002".into(),
        maintainer: "w6-p2-maint-0003".into(),
        admin: "w6-p2-admin-0004".into(),
    };
    let (addr, _daemon, _data_dir) = spawn_strict(&scratch, &tokens);
    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "p2",
        json!({"default_branch": "main", "mode": "primary"}),
    );

    let remote = auth_url(addr, "acme", "p2", &tokens.writer);
    let maint_remote = auth_url(addr, "acme", "p2", &tokens.maintainer);
    let work = init_work(&scratch.path().join("work"));
    git_ok(&work, &["remote", "add", "origin", &remote]);
    fs::write(work.join("shared.txt"), "base\n").unwrap();
    fs::write(work.join("unrelated.txt"), "base\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "base"]);
    let base0 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", &maint_remote, "main:refs/heads/main"]);

    // Create 4 PRs: #1 (unreviewed conflict on shared.txt), #2/#3/#4 (independent clean PRs).
    let mut pr_nums = Vec::new();
    for (branch, file, content) in [
        ("feat/p1", "shared.txt", "p1-conflict\n"),
        ("feat/p2", "f2.txt", "two\n"),
        ("feat/p3", "f3.txt", "three\n"),
        ("feat/p4", "f4.txt", "four\n"),
    ] {
        git_ok(&work, &["checkout", "-b", branch, &base0]);
        fs::write(work.join(file), content).unwrap();
        git_ok(&work, &["add", "."]);
        git_ok(&work, &["commit", "-m", branch]);
        git_ok(&work, &["push", "origin", branch]);
        let (code, body) = api_json(
            addr,
            "POST",
            "/api/v1/repos/acme/p2/changes",
            Some(&tokens.writer),
            Some(
                &json!({"title": branch, "source_ref": format!("refs/heads/{branch}"), "target_branch": "main"}),
            ),
        );
        assert!(code == 200 || code == 201, "create {branch}: {body}");
        pr_nums.push(body["number"].as_i64().unwrap());
    }
    let [p1, p2, p3, p4] = [pr_nums[0], pr_nums[1], pr_nums[2], pr_nums[3]];

    // 1. Persona pulls pagination + limit=0 validation + default open state.
    let (pc, pl) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/acme/p2/pulls?limit=2&offset=1",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(pc, 200, "paginated persona pulls: {pl}");
    assert_eq!(pl.as_array().unwrap().len(), 2);
    let (c_zero, _) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/acme/p2/pulls?limit=0",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c_zero, 400, "limit=0 must be rejected with 400");

    // 2. Subset /train/plan over only approved [p2, p3, p4] ignores p1 and materializes
    // one combined speculative commit fetchable directly by exact OID!
    let (c_plan, plan) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({
            "changes": [p2, p3, p4],
            "materialize": true,
            "previous_base_oid": base0,
        })),
    );
    assert_eq!(c_plan, 200, "train/plan failed: {plan}");
    assert_eq!(plan["included"].as_array().unwrap().len(), 3);
    assert_eq!(plan["drift_verdict"]["kind"], "unchanged");
    let digest1 = plan["batch_digest"].as_str().unwrap().to_string();
    assert_eq!(digest1.len(), 64);
    let spec_oid = plan["speculative_commit_oid"].as_str().unwrap().to_string();
    assert_eq!(spec_oid.len(), 40);

    // CI runner fetches the exact materialized batch commit OID cleanly!
    let runner = init_work(&scratch.path().join("runner"));
    let reader_url = auth_url(addr, "acme", "p2", &tokens.reader);
    git_ok(&runner, &["fetch", &reader_url, &spec_oid]);
    assert_eq!(git_ok(&runner, &["rev-parse", "FETCH_HEAD"]), spec_oid);

    // Repeating materialize=true on identical state is idempotent and preserves exact commit OID!
    let (c_plan2, plan2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({
            "changes": [p2, p3, p4],
            "materialize": true,
            "previous_base_oid": base0,
        })),
    );
    assert_eq!(c_plan2, 200, "warm idempotent train/plan: {plan2}");
    assert_eq!(
        plan2["speculative_commit_oid"].as_str().unwrap(),
        spec_oid,
        "idempotent materialize must reuse exact commit OID"
    );

    // Reject > 64 requested changes explicitly instead of silently truncating.
    let too_many: Vec<i64> = (1..=65).collect();
    let (c_over, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({"changes": too_many})),
    );
    assert_eq!(c_over, 400);
    let (c_bi_over, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/bisect",
        Some(&tokens.writer),
        Some(&json!({"changes": too_many})),
    );
    assert_eq!(c_bi_over, 400);

    // 3. O(log2 N) /train/bisect splits [p1, p2, p3, p4] into left [p1, p2] and right [p3, p4].
    let (c_bi, bi) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/bisect",
        Some(&tokens.writer),
        Some(&json!({"changes": [p1, p2, p3, p4], "materialize": true})),
    );
    assert_eq!(c_bi, 200, "train/bisect failed: {bi}");
    assert_eq!(bi["split_index"], 2);
    assert_eq!(bi["left"]["included"].as_array().unwrap().len(), 2);
    assert_eq!(bi["right"]["included"].as_array().unwrap().len(), 2);
    assert_ne!(bi["left"]["batch_digest"], bi["right"]["batch_digest"]);

    // 4. Advance main on a DISJOINT file (unrelated.txt) -> drift_verdict = disjoint_clean.
    git_ok(&work, &["checkout", "main"]);
    fs::write(work.join("unrelated.txt"), "main moved safely\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "disjoint main move"]);
    let base1 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", &maint_remote, "main:refs/heads/main"]);

    let (c_d1, d1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({"changes": [p2, p3, p4], "previous_base_oid": base0})),
    );
    assert_eq!(c_d1, 200, "disjoint drift plan: {d1}");
    assert_eq!(d1["drift_verdict"]["kind"], "disjoint_clean");

    // 5. Advance main on an OVERLAPPING file (f2.txt) -> drift_verdict = overlapping.
    fs::write(work.join("f2.txt"), "main touched f2\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "overlapping main move"]);
    git_ok(&work, &["push", &maint_remote, "main:refs/heads/main"]);

    let (c_d2, d2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({"changes": [p2, p3, p4], "previous_base_oid": base1})),
    );
    assert_eq!(c_d2, 200, "overlapping drift plan: {d2}");
    // p2 now conflicts with main on f2.txt -> p2 excluded cleanly, p3 & p4 stay included!
    assert_eq!(d2["included"].as_array().unwrap().len(), 2);
    assert_eq!(d2["excluded"].as_array().unwrap().len(), 1);
    assert_eq!(d2["excluded"][0]["change_number"], p2);
    // And checking overlap directly when p2 doesn't conflict (on p3 touching f3.txt vs main touching f3.txt):
    fs::write(work.join("f3.txt"), "three\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "identical f3 on main"]);
    git_ok(&work, &["push", &maint_remote, "main:refs/heads/main"]);
    let (c_d3, d3) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({"changes": [p3, p4], "previous_base_oid": base1})),
    );
    assert_eq!(c_d3, 200, "overlap check: {d3}");
    assert_eq!(d3["drift_verdict"]["kind"], "overlapping");
    assert!(
        d3["drift_verdict"]["overlapping_paths"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "f3.txt"),
        "must identify f3.txt overlap: {d3}"
    );

    // 6. Soundness: ZERO_OID and non-ancestor previous_base_oid must return unverifiable,
    // never false disjoint_clean.
    let (c_z, dz) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({"changes": [p3, p4], "previous_base_oid": "0".repeat(40)})),
    );
    assert_eq!(c_z, 200);
    assert_eq!(dz["drift_verdict"]["kind"], "unverifiable");

    let p4_head = d3["included"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["change_number"] == p4)
        .unwrap()["head_oid"]
        .as_str()
        .unwrap()
        .to_string();
    let (c_na, dna) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/p2/train/plan",
        Some(&tokens.writer),
        Some(&json!({"changes": [p3, p4], "previous_base_oid": p4_head})),
    );
    assert_eq!(c_na, 200);
    assert_eq!(
        dna["drift_verdict"]["kind"], "unverifiable",
        "non-ancestor previous_base_oid must be unverifiable: {dna}"
    );

    // 7. Soundness (P1-6): After main advanced, stale mergeability on p4 must NOT
    // pair live base_oid with stale merge_tree_oid or report delivery_gate=ready.
    let (c_st, st_list) = api_json(
        addr,
        "GET",
        "/api/v1/persona/repos/acme/p2/pulls?state=open",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c_st, 200);
    let p4_str = p4.to_string();
    let p4_status = st_list
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["number"].as_str() == Some(p4_str.as_str()))
        .unwrap();
    assert_eq!(
        p4_status["merge_proof"]["merge_tree_oid"]
            .as_str()
            .unwrap_or(""),
        "",
        "stale mergeability must not emit stale merge_tree_oid: {p4_status}"
    );
    assert_eq!(
        p4_status["delivery_gate"]["kind"], "pending",
        "stale mergeability must be pending, never ready: {p4_status}"
    );
}

#[test]
fn test_zero_checkout_odb_tree_and_delta_scan_caching_and_security() {
    let scratch = ScratchDir::new("odb-tree-scan");
    let tokens = TokenSet {
        reader: "w7-scan-reader-0001".into(),
        writer: "w7-scan-writer-0002".into(),
        maintainer: "w7-scan-maint-0003".into(),
        admin: "w7-scan-admin-0004".into(),
    };
    let (addr, _daemon, data_dir) = spawn_strict(&scratch, &tokens);
    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "scanrepo",
        json!({
            "default_branch": "main",
            "mode": "primary",
            "hide_ref_prefixes": ["refs/heads/artifacts/"],
        }),
    );

    let bare_repo = data_dir.join("dp-repos/acme/scanrepo/repo.git");
    let maint_remote = auth_url(addr, "acme", "scanrepo", &tokens.maintainer);
    let work = init_work(&scratch.path().join("work"));
    fs::create_dir_all(work.join(".graft")).unwrap();
    fs::write(
        work.join(".graft/policy.json"),
        serde_json::to_string_pretty(&json!({
            "scan_exclude_globs": ["vendor/**"],
            "custom_rules": [
                {
                    "id": "no-corp-canary",
                    "pattern": "CORP_CANARY_TOKEN_[0-9]{4}",
                    "description": "Reject synthetic canary markers"
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    fs::write(work.join("README.md"), "# Clean repo\n").unwrap();
    fs::write(work.join("src_a.txt"), "hello world\n").unwrap();
    fs::write(work.join("src_b.txt"), "hello world\n").unwrap(); // duplicate blob OID of src_a.txt
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "clean main with trusted policy"]);
    let main_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", &maint_remote, "main:refs/heads/main"]);

    // 1. Cold FullTree scan on clean main with Read token -> Clean, 0 cached, 3 unique blobs
    // (.graft/policy.json, README.md, and deduplicated src_a.txt == src_b.txt).
    let (c1, r1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": "refs/heads/main"}})),
    );
    assert_eq!(c1, 200, "cold full_tree scan failed: {r1}");
    assert_eq!(r1["outcome"]["kind"], "clean", "{r1}");
    assert_eq!(r1["repo"], "acme/scanrepo");
    assert_eq!(r1["policy_base_oid"], main_oid);
    assert_eq!(r1["rev_oid"], main_oid);
    assert_eq!(r1["total_entries"], 4);
    assert_eq!(r1["unique_blobs"], 3);
    assert_eq!(r1["scanned_blobs"], 3);
    assert_eq!(r1["cached_blobs"], 0);

    // 2. Warm FullTree scan on identical main -> 100% content-addressed cache hit (0 blobs read!).
    let (c2, r2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": "refs/heads/main"}})),
    );
    assert_eq!(c2, 200, "warm full_tree scan failed: {r2}");
    assert_eq!(r2["outcome"]["kind"], "clean");
    assert_eq!(r2["unique_blobs"], 3);
    assert_eq!(
        r2["scanned_blobs"], 0,
        "warm scan must hit cache 100%: {r2}"
    );
    assert_eq!(
        r2["cached_blobs"], 3,
        "warm scan must hit all 3 blobs: {r2}"
    );

    // 3. Create untrusted PR branch directly in bare ODB (simulating mirrored GitHub PR) that:
    //    - injects a GitHub PAT secret in TWO files with identical content (duplicate blob OID),
    //    - injects a custom-rule canary match,
    //    - places a secret under excluded `vendor/secret.txt`,
    //    - places a secret inside a NUL-byte binary blob `assets/bin.dat`,
    //    - attempts to tamper `.graft/policy.json` to disable all rules & exclude everything (`**`).
    let synth_pat = format!("{}_{}", "ghp", "A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6Q7R8");
    git_ok(&work, &["checkout", "-b", "feat/scan", &main_oid]);
    fs::create_dir_all(work.join("leaks")).unwrap();
    fs::create_dir_all(work.join("vendor")).unwrap();
    fs::create_dir_all(work.join("assets")).unwrap();
    fs::write(
        work.join("leaks/secret.txt"),
        format!("token={synth_pat}\n"),
    )
    .unwrap();
    fs::write(
        work.join("leaks/secret_dup.txt"),
        format!("token={synth_pat}\n"),
    )
    .unwrap();
    fs::write(
        work.join("leaks/custom.txt"),
        "marker=CORP_CANARY_TOKEN_9042\n",
    )
    .unwrap();
    fs::write(
        work.join("vendor/secret.txt"),
        format!("ignored={synth_pat}\n"),
    )
    .unwrap();
    let mut bin_payload = vec![0u8, 1u8, 2u8, 0u8];
    bin_payload.extend_from_slice(format!("binary_token={synth_pat}\n").as_bytes());
    fs::write(work.join("assets/bin.dat"), &bin_payload).unwrap();
    fs::write(
        work.join(".graft/policy.json"),
        r#"{"scan_exclude_globs":["**"],"custom_rules":[]}"#,
    )
    .unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(
        &work,
        &["commit", "-m", "untrusted PR with leaks and policy tamper"],
    );
    let feat_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(
        &bare_repo,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/feat/scan:refs/heads/feat/scan",
        ],
    );
    // Also create a hidden ref and an allowed train ref pointing to main.
    git_ok(
        &bare_repo,
        &["update-ref", "refs/heads/artifacts/secret", &main_oid],
    );
    git_ok(
        &bare_repo,
        &["update-ref", "refs/graft/internal", &main_oid],
    );
    git_ok(
        &bare_repo,
        &["update-ref", "refs/graft/train/batch-1", &main_oid],
    );

    // 4. FullTree scan on feat/scan with default SkipBinary:
    //    - Trusted main policy still applies (tampered PR policy ignored!).
    //    - Unchanged README.md + src_a.txt/src_b.txt hit cache (2 cached blobs!).
    //    - Both leaks/secret.txt & leaks/secret_dup.txt reported from 1 scanned duplicate blob.
    //    - leaks/custom.txt caught by main's custom rule.
    //    - vendor/secret.txt excluded (excluded_paths == 1).
    //    - assets/bin.dat skipped as binary (binary_blobs == 1).
    // 4. FullTree scan on feat/scan with default ScanRaw (fail-closed):
    //    - Trusted main policy still applies (tampered PR policy ignored!).
    //    - Unchanged README.md + src_a.txt/src_b.txt hit cache (2 cached blobs!).
    //    - Both leaks/secret.txt & leaks/secret_dup.txt reported from 1 scanned duplicate blob.
    //    - leaks/custom.txt caught by main's custom rule.
    //    - assets/bin.dat ALSO caught by default ScanRaw!
    //    - vendor/secret.txt excluded (excluded_paths == 1).
    let (c3, r3) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": "refs/heads/feat/scan"}})),
    );
    assert_eq!(c3, 200, "full_tree feat/scan failed: {r3}");
    assert_eq!(r3["outcome"]["kind"], "findings", "{r3}");
    assert_eq!(r3["policy_base_oid"], main_oid);
    assert_eq!(
        r3["cached_blobs"], 2,
        "unchanged blobs from main must hit cache: {r3}"
    );
    assert_eq!(r3["excluded_paths"], 1, "vendor/** must be excluded: {r3}");
    assert_eq!(
        r3["binary_blobs"], 0,
        "ScanRaw default scans binary blobs: {r3}"
    );
    let paths3: Vec<&str> = r3["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(paths3.contains(&"leaks/secret.txt"), "{r3}");
    assert!(
        paths3.contains(&"leaks/secret_dup.txt"),
        "duplicate tainted blob must report every non-excluded path: {r3}"
    );
    assert!(
        paths3.contains(&"leaks/custom.txt"),
        "trusted custom rule must hold: {r3}"
    );
    assert!(
        paths3.contains(&"assets/bin.dat"),
        "default ScanRaw must catch secrets inside binary blobs: {r3}"
    );
    assert!(!paths3.contains(&"vendor/secret.txt"), "{r3}");

    // 5. Explicit SkipBinary opt-in binds binary_mode into rules_digest -> skips assets/bin.dat without cache collision!
    let (c4, r4) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "full_tree", "rev": "refs/heads/feat/scan"},
            "binary_mode": {"kind": "skip_binary"}
        })),
    );
    assert_eq!(c4, 200, "skip_binary failed: {r4}");
    assert_eq!(r4["outcome"]["kind"], "findings");
    assert_eq!(
        r4["binary_blobs"], 1,
        "SkipBinary must skip NUL binary: {r4}"
    );
    assert!(
        !r4["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["path"] == "assets/bin.dat"),
        "skip_binary must not collide with scan_raw cache entries: {r4}"
    );

    // 6. Delta { base, head } scans ONLY changed entries (6 changed files, 0 blobs scanned due to warm cache!).
    let (c5, r5) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "delta", "base": "refs/heads/main", "head": "refs/heads/feat/scan"}
        })),
    );
    assert_eq!(c5, 200, "delta scan failed: {r5}");
    assert_eq!(r5["outcome"]["kind"], "findings");
    assert_eq!(r5["rev_oid"], feat_oid);
    assert_eq!(r5["merge_base_oid"], main_oid);
    assert_eq!(
        r5["total_entries"], 6,
        "only the 6 added/modified files in delta: {r5}"
    );
    assert_eq!(
        r5["scanned_blobs"], 0,
        "all delta blobs already cached from full_tree: {r5}"
    );
    assert_eq!(r5["findings"].as_array().unwrap().len(), 4, "{r5}");

    // 7. Fail-closed max_findings truncation -> outcome.kind == "truncated".
    let (c6, r6) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "delta", "base": "main", "head": "feat/scan"},
            "max_findings": 1
        })),
    );
    assert_eq!(c6, 200, "truncated scan failed: {r6}");
    assert_eq!(r6["outcome"]["kind"], "truncated", "{r6}");
    assert_eq!(r6["findings"].as_array().unwrap().len(), 1);

    // 8. Tight max_blob_bytes on a fresh commit marks oversized WITHOUT poisoning cache!
    git_ok(&work, &["checkout", "-b", "feat/oversized", &main_oid]);
    fs::write(
        work.join("big_secret.txt"),
        format!("prefix-padding-to-exceed-16-bytes-{synth_pat}\n"),
    )
    .unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "oversized secret blob"]);
    git_ok(
        &bare_repo,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/feat/oversized:refs/heads/feat/oversized",
        ],
    );
    let (c7a, r7a) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "delta", "base": "main", "head": "feat/oversized"},
            "max_blob_bytes": 16
        })),
    );
    assert_eq!(c7a, 200, "tight max_blob_bytes delta failed: {r7a}");
    assert_eq!(r7a["oversized_blobs"], 1, "{r7a}");
    assert_eq!(
        r7a["scanned_blobs"], 0,
        "oversized blob must not count as scanned: {r7a}"
    );
    assert_eq!(
        r7a["outcome"]["kind"], "truncated",
        "oversized blob must fail closed as truncated, never clean: {r7a}"
    );
    // Re-scanning with default max_blob_bytes must NOT hit a poisoned Oversized cache entry!
    let (c7b, r7b) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "delta", "base": "main", "head": "feat/oversized"}
        })),
    );
    assert_eq!(
        c7b, 200,
        "default max_blob_bytes delta after tight cap failed: {r7b}"
    );
    assert_eq!(
        r7b["outcome"]["kind"], "findings",
        "Oversized must never poison cache: {r7b}"
    );
    assert_eq!(r7b["scanned_blobs"], 1, "{r7b}");
    assert_eq!(r7b["findings"][0]["path"], "big_secret.txt");

    // 9. Hidden-ref & internal-ref isolation for Read tokens vs allowed refs/graft/train/*.
    for hidden in [
        "refs/heads/artifacts/secret",
        "artifacts/secret",
        "refs/graft/internal",
        "refs/graft/train/../../internal",
    ] {
        let (ch, bh) = api_json(
            addr,
            "POST",
            "/api/v1/repos/acme/scanrepo/scan",
            Some(&tokens.reader),
            Some(&json!({"scope": {"kind": "full_tree", "rev": hidden}})),
        );
        assert!(
            ch == 400 || ch == 404,
            "hidden/invalid rev {hidden} must be rejected (got {ch}): {bh}"
        );
    }
    let (ct, rt) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": "refs/graft/train/batch-1"}})),
    );
    assert_eq!(
        ct, 200,
        "refs/graft/train/* must be scannable by Read CI tokens: {rt}"
    );
    assert_eq!(rt["outcome"]["kind"], "clean");

    // 10. Multi-worker parallel cat-file --batch path (>= 70 unique blobs) + refs/replace/* cache bypass.
    git_ok(&work, &["checkout", "-b", "feat/parallel", &main_oid]);
    fs::create_dir_all(work.join("bulk")).unwrap();
    for i in 0..72 {
        let body = if i == 55 {
            format!("file {i} carries {synth_pat}\n")
        } else {
            format!("clean file payload #{i}\n")
        };
        fs::write(work.join(format!("bulk/f_{i:03}.txt")), body).unwrap();
    }
    git_ok(&work, &["add", "."]);
    git_ok(
        &work,
        &["commit", "-m", "72 unique blobs for parallel worker fanout"],
    );
    git_ok(
        &bare_repo,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/feat/parallel:refs/heads/feat/parallel",
        ],
    );
    let (cp1, rp1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": "refs/heads/feat/parallel"}})),
    );
    assert_eq!(cp1, 200, "parallel 72-blob scan failed: {rp1}");
    assert_eq!(rp1["outcome"]["kind"], "findings", "{rp1}");
    assert_eq!(
        rp1["scanned_blobs"], 72,
        "72 new blobs must be scanned in parallel: {rp1}"
    );
    assert_eq!(rp1["cached_blobs"], 3, "3 main blobs must hit cache: {rp1}");
    assert_eq!(rp1["findings"].as_array().unwrap().len(), 1);
    assert_eq!(rp1["findings"][0]["path"], "bulk/f_055.txt");

    // Warm repeat hits 100% cache (75 cached, 0 scanned).
    let (cp2, rp2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": "refs/heads/feat/parallel"}})),
    );
    assert_eq!(cp2, 200);
    assert_eq!(rp2["scanned_blobs"], 0);
    assert_eq!(rp2["cached_blobs"], 75);
    assert_eq!(rp2["findings"][0]["path"], "bulk/f_055.txt");

    // Install a refs/replace/<blob_oid> replacing clean bulk/f_000.txt with the tainted blob ->
    // BlobScanCache MUST bypass so the replaced secret is detected immediately!
    let clean_blob = git_ok(
        &bare_repo,
        &["rev-parse", "refs/heads/feat/parallel:bulk/f_000.txt"],
    );
    let tainted_blob = git_ok(
        &bare_repo,
        &["rev-parse", "refs/heads/feat/parallel:bulk/f_055.txt"],
    );
    git_ok(
        &bare_repo,
        &[
            "update-ref",
            &format!("refs/replace/{clean_blob}"),
            &tainted_blob,
        ],
    );
    let (cp3, rp3) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": "refs/heads/feat/parallel"}})),
    );
    assert_eq!(cp3, 200, "refs/replace scan failed: {rp3}");
    assert_eq!(
        rp3["cached_blobs"], 0,
        "refs/replace/* must bypass blob scan cache: {rp3}"
    );
    let repl_paths: Vec<&str> = rp3["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert!(
        repl_paths.contains(&"bulk/f_000.txt"),
        "refs/replace tainted blob must be detected: {rp3}"
    );
    // Clean up replace ref so subsequent checks exercise normal cacheable flow.
    git_ok(
        &bare_repo,
        &["update-ref", "-d", &format!("refs/replace/{clean_blob}")],
    );

    // 11. P1-1 regression: Delta must catch symlink (120000) -> regular file (100644) typechange
    //     containing a secret, while skipping pure chmod (100644 -> 100755) with identical blob OID!
    git_ok(&work, &["checkout", "-b", "feat/typebase", &main_oid]);
    #[cfg(unix)]
    std::os::unix::fs::symlink("README.md", work.join("link_target")).unwrap();
    git_ok(&work, &["add", "link_target"]);
    git_ok(&work, &["commit", "-m", "add symlink"]);
    git_ok(
        &bare_repo,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/feat/typebase:refs/heads/feat/typebase",
        ],
    );
    git_ok(&work, &["checkout", "-b", "feat/typechange"]);
    fs::remove_file(work.join("link_target")).unwrap();
    fs::write(
        work.join("link_target"),
        format!("typechange_secret={synth_pat}\n"),
    )
    .unwrap();
    git_ok(&work, &["update-index", "--chmod=+x", "src_a.txt"]);
    git_ok(&work, &["add", "link_target"]);
    git_ok(
        &work,
        &["commit", "-m", "symlink->regular secret + pure chmod"],
    );
    git_ok(
        &bare_repo,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/feat/typechange:refs/heads/feat/typechange",
        ],
    );
    let (ctc, rtc) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "delta", "base": "feat/typebase", "head": "feat/typechange"}
        })),
    );
    assert_eq!(ctc, 200, "typechange delta failed: {rtc}");
    assert_eq!(rtc["outcome"]["kind"], "findings", "{rtc}");
    assert_eq!(
        rtc["total_entries"], 1,
        "only symlink->regular file must enter delta, pure chmod src_a.txt skipped: {rtc}"
    );
    assert_eq!(rtc["findings"][0]["path"], "link_target");

    // 12. P2-7 regression: Malformed .graft/policy.json on default branch must fail closed (400).
    git_ok(
        &work,
        &["checkout", "-f", "-b", "feat/badpolicy", &main_oid],
    );
    fs::write(work.join(".graft/policy.json"), "{not-valid-json").unwrap();
    git_ok(&work, &["add", ".graft/policy.json"]);
    git_ok(&work, &["commit", "-m", "corrupt default-branch policy"]);
    let bad_policy_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(
        &bare_repo,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/feat/badpolicy:refs/heads/main",
        ],
    );
    let (cbp, bbp) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/scanrepo/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": bad_policy_oid}})),
    );
    assert_eq!(
        cbp, 400,
        "malformed .graft/policy.json on default branch must fail closed with 400: {bbp}"
    );
}

#[test]
fn test_merkle_scan_incremental_parity_and_tight_blob_limit() {
    let scratch = ScratchDir::new("merkle-scan-parity");
    let tokens = TokenSet {
        reader: "w8-merkle-reader-0001".into(),
        writer: "w8-merkle-writer-0002".into(),
        maintainer: "w8-merkle-maint-0003".into(),
        admin: "w8-merkle-admin-0004".into(),
    };
    let (addr, _daemon, data_dir) = spawn_strict(&scratch, &tokens);
    let _ = create_repo(
        addr,
        &tokens.admin,
        "acme",
        "merkle",
        json!({"default_branch": "main", "mode": "primary"}),
    );
    let bare = data_dir.join("dp-repos/acme/merkle/repo.git");
    let remote = auth_url(addr, "acme", "merkle", &tokens.maintainer);
    let work = init_work(&scratch.path().join("work"));
    let pat = format!("{}_{}", "ghp", "Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6L5K4J3I2");

    // Base main: clean trusted policy pushed via HTTP.
    fs::create_dir_all(work.join(".graft")).unwrap();
    fs::write(
        work.join(".graft/policy.json"),
        r#"{"scan_exclude_globs":["vendor/**"]}"#,
    )
    .unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "clean trusted policy"]);
    git_ok(&work, &["push", &remote, "main:refs/heads/main"]);

    // Commit 1 (mirrored branch): clean + excluded + oversized (200B when max_blob=100) + symlink + binary + secret.
    fs::create_dir_all(work.join("vendor")).unwrap();
    fs::write(work.join("a_clean.txt"), "hello clean world\n").unwrap();
    fs::write(work.join("b_dup.txt"), "hello clean world\n").unwrap();
    fs::write(work.join("c_big.txt"), "x".repeat(200)).unwrap();
    fs::write(work.join("d_reg_to_link.txt"), format!("old={pat}\n")).unwrap();
    fs::write(work.join("e_bin.dat"), b"\0\x01binary-payload\n").unwrap();
    fs::write(work.join("vendor/ign.txt"), format!("skip={pat}\n")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("a_clean.txt", work.join("f_link_to_reg")).unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "c1 base"]);
    let c1 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(
        &bare,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/main:refs/heads/feat/merkle-1",
        ],
    );

    // Prime warm snapshot for both ScanRaw (max_blob=100) and SkipBinary (max_blob=100).
    let req_raw = |rev: &str| {
        json!({
            "scope": {"kind": "full_tree", "rev": rev},
            "max_blob_bytes": 100
        })
    };
    let req_skip = |rev: &str| {
        json!({
            "scope": {"kind": "full_tree", "rev": rev},
            "binary_mode": {"kind": "skip_binary"},
            "max_blob_bytes": 100
        })
    };
    let (s1, r1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&req_raw(&c1)),
    );
    assert_eq!(s1, 200, "{r1}");
    assert_eq!(r1["oversized_blobs"], 1, "{r1}");
    assert_eq!(r1["findings"].as_array().unwrap().len(), 1, "{r1}");
    let (s1s, r1s) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&req_skip(&c1)),
    );
    assert_eq!(s1s, 200, "{r1s}");
    assert_eq!(r1s["binary_blobs"], 1, "{r1s}");

    // Commit 2: exercise every Merkle transition at once:
    // - shrink c_big.txt (oversized -> normal)
    // - grow a_clean.txt (normal -> oversized)
    // - pure chmod on b_dup.txt (same OID -> 0 change)
    // - replace d_reg_to_link.txt (regular finding -> symlink, finding disappears!)
    // - replace f_link_to_reg (symlink -> regular with secret!)
    // - add g_secret.txt & h_secret_dup.txt (duplicate tainted OID)
    // - delete vendor/ign.txt (excluded_paths decrements)
    // - delete e_bin.dat (binary_blobs decrements under SkipBinary)
    fs::write(work.join("c_big.txt"), "small now\n").unwrap();
    fs::write(work.join("a_clean.txt"), "y".repeat(220)).unwrap();
    git_ok(&work, &["update-index", "--chmod=+x", "b_dup.txt"]);
    fs::remove_file(work.join("d_reg_to_link.txt")).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink("b_dup.txt", work.join("d_reg_to_link.txt")).unwrap();
    fs::remove_file(work.join("f_link_to_reg")).unwrap();
    fs::write(work.join("f_link_to_reg"), format!("link_now={pat}\n")).unwrap();
    fs::write(work.join("g_secret.txt"), format!("dup={pat}\n")).unwrap();
    fs::write(work.join("h_secret_dup.txt"), format!("dup={pat}\n")).unwrap();
    fs::remove_file(work.join("vendor/ign.txt")).unwrap();
    fs::remove_file(work.join("e_bin.dat")).unwrap();
    git_ok(&work, &["add", "-A"]);
    git_ok(&work, &["commit", "-m", "c2 complex merkle transitions"]);
    let c2 = git_ok(&work, &["rev-parse", "HEAD"]);
    // Commit 3: empty commit sharing identical tree_oid with c2 (tests ScanFullTree exact hit with distinct rev_oid).
    git_ok(&work, &["commit", "--allow-empty", "-m", "c3 same tree"]);
    let c3 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(
        &bare,
        &[
            "fetch",
            work.to_str().unwrap(),
            "refs/heads/main:refs/heads/feat/merkle",
        ],
    );

    // Incremental Merkle scan on c2 (both ScanRaw & SkipBinary).
    let (s2, r2_inc) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&req_raw(&c2)),
    );
    assert_eq!(s2, 200, "{r2_inc}");
    assert_eq!(r2_inc["outcome"]["kind"], "findings", "{r2_inc}");
    assert_eq!(r2_inc["oversized_blobs"], 1, "{r2_inc}");
    assert_eq!(r2_inc["excluded_paths"], 0, "{r2_inc}");
    let (s2s, r2s_inc) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&req_skip(&c2)),
    );
    assert_eq!(s2s, 200, "{r2s_inc}");
    assert_eq!(r2s_inc["binary_blobs"], 0, "{r2s_inc}");

    // Same-tree commit c3 must hit ScanFullTree cache (0 scanned, rev_oid == c3).
    let (s3, r3_hit) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&req_raw(&c3)),
    );
    assert_eq!(s3, 200, "{r3_hit}");
    assert_eq!(r3_hit["rev_oid"], c3);
    assert_eq!(r3_hit["scanned_blobs"], 0, "{r3_hit}");
    assert_eq!(r3_hit["findings"], r2_inc["findings"]);

    // Cross-check 100% field-for-field parity against a cold scan (bypassing cache via fresh max_findings=199).
    let (sc, r2_cold) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "full_tree", "rev": c2},
            "max_blob_bytes": 100,
            "max_findings": 199
        })),
    );
    assert_eq!(sc, 200, "{r2_cold}");
    for field in [
        "outcome",
        "total_entries",
        "unique_blobs",
        "excluded_paths",
        "oversized_blobs",
        "binary_blobs",
        "findings",
    ] {
        assert_eq!(
            r2_inc[field], r2_cold[field],
            "Merkle incremental mismatch on {field}: inc={r2_inc} cold={r2_cold}"
        );
    }

    // Tight-after-wide max_blob_bytes regression: cache a 200B clean blob at max_blob=1024,
    // then scan Delta and FullTree at max_blob=64 -> MUST report oversized/truncated, never clean!
    let (sw, rw) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "delta", "base": c1, "head": c2},
            "max_blob_bytes": 1024
        })),
    );
    assert_eq!(sw, 200, "{rw}");
    assert_eq!(rw["oversized_blobs"], 0, "{rw}");
    let (st, rt) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({
            "scope": {"kind": "delta", "base": c1, "head": c2},
            "max_blob_bytes": 64
        })),
    );
    assert_eq!(st, 200, "{rt}");
    assert_eq!(
        rt["oversized_blobs"], 1,
        "tight max_blob_bytes after wider cached scan must still detect oversized blob: {rt}"
    );

    // Findings-cap fallback: scanning c2 with max_findings=1 after priming c1 with max_findings=1
    // must fail-closed as Truncated with exactly 1 finding.
    let (sm1, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(
            &json!({"scope": {"kind": "full_tree", "rev": c1}, "max_blob_bytes": 100, "max_findings": 1}),
        ),
    );
    assert_eq!(sm1, 200);
    let (sm2, rm2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(
            &json!({"scope": {"kind": "full_tree", "rev": c2}, "max_blob_bytes": 100, "max_findings": 1}),
        ),
    );
    assert_eq!(sm2, 200, "{rm2}");
    assert_eq!(rm2["outcome"]["kind"], "truncated", "{rm2}");
    assert_eq!(rm2["findings"].as_array().unwrap().len(), 1, "{rm2}");

    // Red-team regression 1 (P1): non-UTF-8 paths colliding under lossy UTF-8 (`0xfe.txt` vs `0xff.txt`)
    // must NOT clobber each other in TreeScanSnapshot (neither on add nor on delete).
    let hash_blob = |data: &[u8]| -> String {
        let mut child = Command::new("git")
            .current_dir(&bare)
            .args(["hash-object", "-w", "--stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let mk_tree = |entries: &[(&[u8], &str)]| -> String {
        let mut payload = Vec::new();
        for (name, oid) in entries {
            payload.extend_from_slice(b"100644 blob ");
            payload.extend_from_slice(oid.as_bytes());
            payload.push(b'\t');
            payload.extend_from_slice(name);
            payload.push(0);
        }
        let mut child = Command::new("git")
            .current_dir(&bare)
            .args(["mktree", "-z"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        std::io::Write::write_all(child.stdin.as_mut().unwrap(), &payload).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let mk_commit = |tree: &str, parents: &[&str], msg: &str| -> String {
        let mut cmd = Command::new("git");
        cmd.current_dir(&bare)
            .env("GIT_AUTHOR_NAME", "t")
            .env("GIT_AUTHOR_EMAIL", "t@example.com")
            .env("GIT_AUTHOR_DATE", "1700000000 +0000")
            .env("GIT_COMMITTER_NAME", "t")
            .env("GIT_COMMITTER_EMAIL", "t@example.com")
            .env("GIT_COMMITTER_DATE", "1700000000 +0000")
            .args(["commit-tree", tree]);
        for p in parents {
            cmd.args(["-p", p]);
        }
        cmd.args(["-m", msg]);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let s_blob1 = hash_blob(format!("secret1={pat}\n").as_bytes());
    let s_blob2 = hash_blob(format!("secret2={pat}\n").as_bytes());
    let c_blob = hash_blob(b"totally clean\n");
    let t_both_sec = mk_tree(&[(b"\xfe.txt", &s_blob1), (b"\xff.txt", &s_blob2)]);
    let t_both_sec_plus = mk_tree(&[
        (b"z.txt", &c_blob),
        (b"\xfe.txt", &s_blob1),
        (b"\xff.txt", &s_blob2),
    ]);
    let t_sec_and_clean = mk_tree(&[(b"\xfe.txt", &s_blob1), (b"\xff.txt", &c_blob)]);
    let t_sec_only = mk_tree(&[(b"\xfe.txt", &s_blob1)]);
    let u_both_1 = mk_commit(&t_both_sec, &[], "two colliding secrets");
    let u_both_2 = mk_commit(&t_both_sec_plus, &[&u_both_1], "add clean file");
    let u_del_1 = mk_commit(&t_sec_and_clean, &[], "secret + colliding clean");
    let u_del_2 = mk_commit(&t_sec_only, &[&u_del_1], "delete colliding clean");
    for (rname, oid) in [
        ("refs/heads/feat/nu-b1", &u_both_1),
        ("refs/heads/feat/nu-b2", &u_both_2),
        ("refs/heads/feat/nu-d1", &u_del_1),
        ("refs/heads/feat/nu-d2", &u_del_2),
    ] {
        git_ok(&bare, &["update-ref", rname, oid]);
    }
    let (sb1, rb1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": u_both_1}, "max_findings": 197})),
    );
    assert_eq!(sb1, 200, "{rb1}");
    assert_eq!(rb1["findings"].as_array().unwrap().len(), 2, "{rb1}");
    let (sb2, rb2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": u_both_2}, "max_findings": 197})),
    );
    assert_eq!(sb2, 200, "{rb2}");
    assert_eq!(
        rb2["findings"].as_array().unwrap().len(),
        2,
        "incremental scan must retain both colliding non-UTF8 findings: {rb2}"
    );
    let (sd1, rd1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": u_del_1}, "max_findings": 196})),
    );
    assert_eq!(sd1, 200, "{rd1}");
    assert_eq!(rd1["findings"].as_array().unwrap().len(), 1, "{rd1}");
    let (sd2, rd2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": u_del_2}, "max_findings": 196})),
    );
    assert_eq!(sd2, 200, "{rd2}");
    assert_eq!(
        rd2["outcome"]["kind"], "findings",
        "deleting colliding clean 0xff.txt must not drop 0xfe.txt secret finding: {rd2}"
    );
    assert_eq!(rd2["findings"].as_array().unwrap().len(), 1, "{rd2}");

    // Red-team regression 2 (P2): browse priming `<tree_oid>^{tree}` must NOT allow tree OIDs
    // to bypass commit validation in `/scan`.
    let c2_tree = git_ok(&bare, &["rev-parse", &format!("{c2}^{{tree}}")]);
    let (bt_code, _) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/acme/merkle/tree?ref={c2_tree}%5E%7Btree%7D"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(bt_code, 200);
    let (ts_code, ts_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": c2_tree}})),
    );
    assert!(
        ts_code == 400 || ts_code == 404,
        "raw tree OID must be rejected by /scan even after browse tree peel: {ts_code} {ts_body}"
    );

    // Red-team regression 3 (P2): criss-cross DAG merge-base cache must preserve `(base, head)` order.
    let fa1 = hash_blob(b"a1\n");
    let fb1 = hash_blob(b"b1\n");
    let t_root = mk_tree(&[(b"a.txt", &c_blob)]);
    let t_m1 = mk_tree(&[(b"a.txt", &fa1)]);
    let t_m2 = mk_tree(&[(b"b.txt", &fb1)]);
    let cc_root = mk_commit(&t_root, &[], "cc root");
    let cc_m1 = mk_commit(&t_m1, &[&cc_root], "cc m1");
    let cc_m2 = mk_commit(&t_m2, &[&cc_root], "cc m2");
    let cc_n1 = mk_commit(&t_m1, &[&cc_m1, &cc_m2], "cc n1");
    let cc_n2 = mk_commit(&t_m2, &[&cc_m2, &cc_m1], "cc n2");
    git_ok(&bare, &["update-ref", "refs/heads/feat/cc-n1", &cc_n1]);
    git_ok(&bare, &["update-ref", "refs/heads/feat/cc-n2", &cc_n2]);
    let exp_mb_12 = git_ok(&bare, &["merge-base", &cc_n1, &cc_n2]);
    let exp_mb_21 = git_ok(&bare, &["merge-base", &cc_n2, &cc_n1]);
    assert_ne!(
        exp_mb_12, exp_mb_21,
        "criss-cross fixture must be order-sensitive"
    );
    let (scc1, rcc1) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "delta", "base": cc_n1, "head": cc_n2}})),
    );
    let (scc2, rcc2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "delta", "base": cc_n2, "head": cc_n1}})),
    );
    assert_eq!(scc1, 200, "{rcc1}");
    assert_eq!(scc2, 200, "{rcc2}");
    assert_eq!(rcc1["merge_base_oid"], exp_mb_12, "{rcc1}");
    assert_eq!(rcc2["merge_base_oid"], exp_mb_21, "{rcc2}");

    // Red-team regression 4 (P2): empty `""`, directory `.graft/policy.json/`, and >4 MiB
    // `.graft/policy.json` on default branch (e.g. mirrored from upstream) must all fail-closed
    // even after `/pulls` warms the non-strict policy cache.
    git_ok(&work, &["checkout", "-B", "pol-clean", "HEAD~3"]);
    fs::write(work.join(".graft/policy.json"), "").unwrap();
    git_ok(&work, &["add", ".graft/policy.json"]);
    git_ok(&work, &["commit", "-m", "empty policy.json"]);
    git_ok(
        &bare,
        &[
            "fetch",
            work.to_str().unwrap(),
            "+refs/heads/pol-clean:refs/heads/main",
        ],
    );
    let (lp1, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/merkle/pulls?limit=5",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lp1, 200);
    let (ep_code, ep_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": c1}})),
    );
    assert_eq!(
        ep_code, 400,
        "empty .graft/policy.json must fail-closed with 400: {ep_body}"
    );

    fs::remove_file(work.join(".graft/policy.json")).unwrap();
    fs::create_dir_all(work.join(".graft/policy.json")).unwrap();
    fs::write(work.join(".graft/policy.json/sub.txt"), "not a blob\n").unwrap();
    git_ok(&work, &["add", "-A"]);
    git_ok(&work, &["commit", "-m", "dir policy.json"]);
    git_ok(
        &bare,
        &[
            "fetch",
            work.to_str().unwrap(),
            "+refs/heads/pol-clean:refs/heads/main",
        ],
    );
    let (lp2, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/merkle/pulls?limit=5",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lp2, 200);
    let (dp_code, dp_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": c1}})),
    );
    assert_eq!(
        dp_code, 400,
        "directory .graft/policy.json must fail-closed with 400: {dp_body}"
    );

    // >4 MiB valid JSON .graft/policy.json (exceeds MAX_READ_BLOB_BYTES=4 MiB) must fail-closed.
    let mut big_pol = Vec::with_capacity(4 * 1024 * 1024 + 128);
    big_pol.extend_from_slice(b"{\"scan_exclude_globs\":[\"vendor/**\"]");
    big_pol.resize(4 * 1024 * 1024 + 64, b' ');
    big_pol.push(b'}');
    let big_pol_oid = hash_blob(&big_pol);
    let g_tree = mk_tree(&[(b"policy.json", &big_pol_oid)]);
    let mut root_payload = Vec::new();
    root_payload.extend_from_slice(b"040000 tree ");
    root_payload.extend_from_slice(g_tree.as_bytes());
    root_payload.extend_from_slice(b"\t.graft\0");
    let mut mkt = Command::new("git")
        .current_dir(&bare)
        .args(["mktree", "-z"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(mkt.stdin.as_mut().unwrap(), &root_payload).unwrap();
    let root_tree = String::from_utf8(mkt.wait_with_output().unwrap().stdout)
        .unwrap()
        .trim()
        .to_string();
    let big_pol_commit = mk_commit(&root_tree, &[], "oversized >4MiB policy.json");
    git_ok(&bare, &["update-ref", "refs/heads/main", &big_pol_commit]);
    let (lp3, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/merkle/pulls?limit=5",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(lp3, 200);
    let (bp_code, bp_body) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/merkle/scan",
        Some(&tokens.reader),
        Some(&json!({"scope": {"kind": "full_tree", "rev": c1}})),
    );
    assert!(
        bp_code >= 400,
        ">4 MiB .graft/policy.json must fail-closed (not silently fall back to defaults): {bp_code} {bp_body}"
    );
}
