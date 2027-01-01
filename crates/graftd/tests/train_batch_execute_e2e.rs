//! CAP-19 V2 E2E proof: cryptographic `batch_digest` atomic batch train
//! execute (`POST /train/plan/execute` + `graft train execute-batch`).
//!
//! Drives the real `graftd` binary, real `git` CLI, real HTTP endpoints and the
//! real `graft` CLI binary.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, OnceLock};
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
            "graftd-track-e-{prefix}-{}-{}",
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

fn init_work(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "track-e-e2e"]);
    git_ok(dir, &["config", "user.email", "track-e@localhost"]);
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
}

fn post_attestation(
    addr: SocketAddr,
    token: &str,
    owner: &str,
    repo: &str,
    a: &AttArgs<'_>,
) -> (u16, Value) {
    let body = json!({
        "check_id": a.check,
        "verdict": a.verdict,
        "base_oid": a.base_oid,
        "head_oid": a.head_oid,
        "policy_hash": a.policy_hash,
    });
    api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/attestations"),
        Some(token),
        Some(&body),
    )
}

fn change_state_and_commit(addr: SocketAddr, token: &str, number: i64) -> (String, String) {
    let (code, body) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/acme/batch/changes/{number}"),
        Some(token),
        None,
    );
    assert_eq!(code, 200, "get change #{number}: {body}");
    let c = body.get("change").cloned().unwrap_or(body);
    (
        c["state"].as_str().unwrap_or("").to_string(),
        c["merged_commit_oid"].as_str().unwrap_or("").to_string(),
    )
}

#[test]
fn test_cap19_batch_digest_atomic_train_execute() {
    let scratch = ScratchDir::new("batch-exec");
    let tokens = TokenSet {
        reader: "te-reader-0001".into(),
        writer: "te-writer-0002".into(),
        maintainer: "te-maint-0003".into(),
        admin: "te-admin-0004".into(),
    };
    let (addr, _guard, data_dir) = spawn_strict(&scratch, &tokens);
    create_repo(
        addr,
        &tokens.admin,
        "acme",
        "batch",
        json!({"required_checks": ["ci/gate"]}),
    );
    let maint_url = auth_url(addr, "acme", "batch", &tokens.maintainer);
    let writer_url = auth_url(addr, "acme", "batch", &tokens.writer);
    let work = init_work(&scratch.path().join("work"));
    fs::write(work.join("README.md"), "base\n").unwrap();
    fs::write(work.join("base.txt"), "base\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "base"]);
    let base_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["remote", "add", "origin", &writer_url]);
    git_ok(&work, &["push", &maint_url, "main:refs/heads/main"]);
    let (policy_base, policy_hash) = policy_triple(addr, &tokens.reader, "acme", "batch");
    assert_eq!(policy_base, base_oid, "policy base must match main");
    assert!(!policy_hash.is_empty());

    // Push 3 independent PRs, each adding a distinct file under batch/.
    let mut prs = Vec::new();
    for i in 1..=3u32 {
        let branch = format!("feat/b{i}");
        git_ok(&work, &["checkout", "-b", &branch, &base_oid]);
        fs::create_dir_all(work.join("batch")).unwrap();
        fs::write(work.join(format!("batch/f{i}.txt")), format!("pr{i}\n")).unwrap();
        git_ok(&work, &["add", "."]);
        git_ok(&work, &["commit", "-m", &format!("add batch/f{i}.txt")]);
        git_ok(&work, &["push", "origin", &branch]);
        let (code, body) = api_json(
            addr,
            "POST",
            "/api/v1/repos/acme/batch/changes",
            Some(&tokens.writer),
            Some(&json!({
                "title": branch,
                "source_ref": format!("refs/heads/{branch}"),
                "target_branch": "main",
            })),
        );
        assert!(code == 200 || code == 201, "create PR {branch}: {body}");
        prs.push(body["number"].as_i64().unwrap());
    }
    let [p1, p2, p3] = [prs[0], prs[1], prs[2]];

    // Acquire 3 matching leases owned by the PR author.
    for i in 1..=3u32 {
        let (code, body) = api_json(
            addr,
            "POST",
            "/api/v1/repos/acme/batch/leases",
            Some(&tokens.writer),
            Some(&json!({
                "scope_kind": "path_prefix",
                "scope_value": format!("batch/f{i}.txt"),
                "ttl_seconds": 3600,
            })),
        );
        assert_eq!(code, 201, "acquire lease {i}: {body}");
    }

    // Plan + materialize the batch.
    let plan_body = json!({"changes": [p1, p2, p3], "materialize": true});
    let (c_plan, plan) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/batch/train/plan",
        Some(&tokens.maintainer),
        Some(&plan_body),
    );
    assert_eq!(c_plan, 200, "train/plan failed: {plan}");
    assert_eq!(plan["included"].as_array().unwrap().len(), 3, "{plan}");
    let digest1 = plan["batch_digest"].as_str().unwrap().to_string();
    assert_eq!(digest1.len(), 64, "batch_digest must be sha256 hex");
    let spec_oid1 = plan["speculative_commit_oid"].as_str().unwrap().to_string();
    assert_eq!(spec_oid1.len(), 40);

    // Execute before attestation fails closed with 409 naming the missing check.
    let exec_body = json!({
        "changes": [p1, p2, p3],
        "batch_digest": digest1,
        "base_oid": base_oid,
    });
    let (c_pre, pre) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/batch/train/plan/execute",
        Some(&tokens.maintainer),
        Some(&exec_body),
    );
    assert_eq!(c_pre, 409, "missing attestation must be 409: {pre}");
    let pre_text = pre.to_string();
    assert!(
        pre_text.contains("ci/gate") && pre_text.contains("missing"),
        "409 must name missing required check: {pre_text}"
    );
    // Writer role is rejected (Maintainer required, matching /train/execute).
    let (c_writer, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/batch/train/plan/execute",
        Some(&tokens.writer),
        Some(&exec_body),
    );
    assert_eq!(c_writer, 403, "writer must not execute batch");
    assert_eq!(
        bare_ok(
            &bare_repo(&data_dir, "acme", "batch"),
            &["rev-parse", "refs/heads/main"]
        ),
        base_oid,
        "failed execute must not move main"
    );

    // Record exact attestation on (speculative_commit_oid, base_oid, policy_hash).
    let (c_att, att) = post_attestation(
        addr,
        &tokens.maintainer,
        "acme",
        "batch",
        &AttArgs {
            check: "ci/gate",
            verdict: "pass",
            base_oid: &base_oid,
            head_oid: &spec_oid1,
            policy_hash: &policy_hash,
        },
    );
    assert_eq!(c_att, 201, "attest: {att}");

    // Wrong batch_digest fails closed (409).
    let (c_wrong, wrong) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/batch/train/plan/execute",
        Some(&tokens.maintainer),
        Some(&json!({
            "changes": [p1, p2, p3],
            "batch_digest": "0".repeat(64),
            "base_oid": base_oid,
        })),
    );
    assert_eq!(c_wrong, 409, "wrong digest must be 409: {wrong}");
    assert!(
        wrong.to_string().contains("batch_digest mismatch"),
        "wrong digest error: {wrong}"
    );

    // Wrong base_oid optimistic lock fails closed (409).
    let (c_base, base_err) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/batch/train/plan/execute",
        Some(&tokens.maintainer),
        Some(&json!({
            "changes": [p1, p2, p3],
            "batch_digest": digest1,
            "base_oid": "1".repeat(40),
        })),
    );
    assert_eq!(c_base, 409, "base_oid mismatch must be 409: {base_err}");

    // Force-push PR1 head -> stale batch_digest fails closed (409).
    git_ok(&work, &["checkout", "feat/b1"]);
    fs::write(work.join("batch/f1.txt"), "pr1 v2\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "pr1 v2"]);
    let p1_head2 = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "--force", "origin", "feat/b1"]);
    let (c_head, head_body) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/acme/batch/changes/{p1}"),
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c_head, 200, "get p1: {head_body}");
    assert_eq!(
        head_body["change"]["head_oid"].as_str().unwrap_or(""),
        p1_head2,
        "force-push must update PR1 head: {head_body}"
    );
    let (c_stale, stale) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/batch/train/plan/execute",
        Some(&tokens.maintainer),
        Some(&exec_body),
    );
    assert_eq!(
        c_stale, 409,
        "stale digest after force-push must be 409: {stale}"
    );
    assert!(
        stale.to_string().contains("batch_digest mismatch"),
        "stale digest error: {stale}"
    );
    assert_eq!(
        bare_ok(
            &bare_repo(&data_dir, "acme", "batch"),
            &["rev-parse", "refs/heads/main"]
        ),
        base_oid,
        "stale execute must not move main"
    );

    // Re-plan fresh batch + attest its exact speculative commit.
    let (c_plan2, plan2) = api_json(
        addr,
        "POST",
        "/api/v1/repos/acme/batch/train/plan",
        Some(&tokens.maintainer),
        Some(&plan_body),
    );
    assert_eq!(c_plan2, 200, "fresh train/plan failed: {plan2}");
    assert_eq!(plan2["included"].as_array().unwrap().len(), 3, "{plan2}");
    let digest2 = plan2["batch_digest"].as_str().unwrap().to_string();
    let spec_oid2 = plan2["speculative_commit_oid"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(digest2, digest1, "force-push must change batch_digest");
    assert_ne!(spec_oid2, spec_oid1);
    let (c_att2, att2) = post_attestation(
        addr,
        &tokens.maintainer,
        "acme",
        "batch",
        &AttArgs {
            check: "ci/gate",
            verdict: "pass",
            base_oid: &base_oid,
            head_oid: &spec_oid2,
            policy_hash: &policy_hash,
        },
    );
    assert_eq!(c_att2, 201, "attest fresh batch: {att2}");

    // Execute via the real `graft train execute-batch` CLI.
    let changes_arg = format!("{p1},{p2},{p3}");
    let out = Command::new(graft_bin())
        .args([
            "train",
            "execute-batch",
            "acme/batch",
            "--changes",
            &changes_arg,
            "--batch-digest",
            &digest2,
            "--base-oid",
            &base_oid,
            "--json",
        ])
        .env("GRAFT_SERVER", format!("http://{addr}"))
        .env("GRAFT_TOKEN", &tokens.maintainer)
        .output()
        .expect("run graft train execute-batch");
    assert!(
        out.status.success(),
        "graft train execute-batch failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid CLI JSON ({e}): {}",
            String::from_utf8_lossy(&out.stdout)
        )
    });
    assert_eq!(rep["repo"], "acme/batch", "{rep}");
    assert_eq!(rep["base_oid"], base_oid.as_str(), "{rep}");
    assert_eq!(rep["new_base_oid"], spec_oid2.as_str(), "{rep}");
    assert_eq!(rep["batch_digest"], digest2.as_str(), "{rep}");
    assert_eq!(rep["speculative_commit_oid"], spec_oid2.as_str(), "{rep}");
    assert_eq!(rep["landed_changes"], json!([p1, p2, p3]), "{rep}");
    assert_eq!(rep["released_leases"], 3, "{rep}");

    // main advanced atomically in one commit containing all 3 files.
    let bare = bare_repo(&data_dir, "acme", "batch");
    assert_eq!(bare_ok(&bare, &["rev-parse", "refs/heads/main"]), spec_oid2);
    assert_eq!(
        bare_ok(&bare, &["rev-parse", &format!("{spec_oid2}^")]),
        base_oid
    );
    assert_eq!(
        bare_ok(
            &bare,
            &["rev-list", "--count", &format!("{base_oid}..{spec_oid2}")]
        ),
        "1",
        "batch must land as a single atomic commit"
    );
    for f in ["batch/f1.txt", "batch/f2.txt", "batch/f3.txt"] {
        assert!(
            bare_git(&bare, &["cat-file", "-e", &format!("main:{f}")])
                .status
                .success(),
            "main must contain {f}"
        );
    }
    assert_eq!(
        bare_ok(&bare, &["show", "main:batch/f1.txt"]),
        "pr1 v2",
        "landed tree must include the mutated PR1 head"
    );

    // All 3 PRs are marked merged with the batch commit OID.
    for p in [p1, p2, p3] {
        let (state, merged) = change_state_and_commit(addr, &tokens.reader, p);
        assert_eq!(state, "merged", "PR #{p} must be merged");
        assert_eq!(merged, spec_oid2, "PR #{p} merged_commit_oid");
    }

    // All matching leases were auto-released.
    let (c_leases, leases) = api_json(
        addr,
        "GET",
        "/api/v1/repos/acme/batch/leases",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(c_leases, 200, "list leases: {leases}");
    assert_eq!(
        leases.as_array().map(Vec::len).unwrap_or(999),
        0,
        "matching leases must be released: {leases}"
    );
}
