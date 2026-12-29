//! Permanent V2 real-binary / real-git / real-HTTP+SSE proofs for ADR-015
//! Link 2 (#10 SSH Git transport, #31 path-lease boundary/enforcement/renew/
//! auto-release, Epic #5).
//!
//! There are no mocks: every assertion drives the compiled `graftd` binary and
//! the pinned real `git`, over either a `GIT_SSH_COMMAND` ForceCommand helper or
//! real Smart HTTP, plus a live SSE subscription.

#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn real_git_bin() -> PathBuf {
    if let Ok(p) = std::env::var("GRAFT_REAL_GIT")
        && Path::new(&p).is_file()
    {
        return PathBuf::from(p);
    }
    let pinned = Path::new("/data00/spawn-toolchain/opt/git-2.52.0/bin/git");
    if pinned.is_file() {
        return pinned.to_path_buf();
    }
    PathBuf::from("git")
}

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("local_addr")
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graftd-link2-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        fs::create_dir_all(&base).expect("create scratch");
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
    log: PathBuf,
}

impl DaemonGuard {
    fn spawn(args: &[String], addr: SocketAddr, log: PathBuf) -> Self {
        let log_file = fs::File::create(&log).expect("daemon log");
        let child = Command::new(graftd_bin())
            .args(args)
            .env_remove("GRAFT_AUTH_MODE")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        let guard = Self { child, log };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
                return guard;
            }
            thread::sleep(Duration::from_millis(25));
        }
        panic!(
            "graftd failed healthz on {addr}; see {}",
            guard.log.display()
        );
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
    let (code, _headers, raw) = http_call(
        addr,
        method,
        path,
        &[("Content-Type", "application/json")],
        auth.as_deref(),
        &body,
    )
    .expect("http api call");
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw)}));
    (code, parsed)
}

fn sha256_hex(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

struct TokenSpec<'a> {
    id: &'a str,
    raw: &'a str,
    login: &'a str,
    kind: &'a str,
    role: &'a str,
    agent_id: &'a str,
}

fn write_tokens_file(dir: &Path, specs: &[TokenSpec<'_>]) -> PathBuf {
    let now = "2026-12-18T00:00:00Z";
    let records: Vec<Value> = specs
        .iter()
        .map(|t| {
            let mut principal = json!({"kind": t.kind, "login": t.login, "role": t.role});
            if !t.agent_id.is_empty() {
                principal["agent_id"] = json!(t.agent_id);
            }
            json!({
                "id": t.id,
                "token_sha256": sha256_hex(t.raw),
                "principal": principal,
                "role": t.role,
                "repos": json!([]),
                "status": "active",
                "created_at": now,
            })
        })
        .collect();
    let path = dir.join("tokens.json");
    fs::write(&path, serde_json::to_vec_pretty(&json!(records)).unwrap()).unwrap();
    path
}

fn git_base() -> Command {
    let mut c = Command::new(real_git_bin());
    c.env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("all_proxy")
        .env_remove("ALL_PROXY");
    c
}

fn git_ok(cwd: &Path, args: &[&str]) -> String {
    let out = git_base()
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run real git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn git_out(cwd: &Path, args: &[&str]) -> std::process::Output {
    git_base()
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run real git")
}

fn http_repo_url(addr: SocketAddr, owner: &str, repo: &str, token: &str) -> String {
    format!(
        "http://{token}@127.0.0.1:{}/{owner}/{repo}.git",
        addr.port()
    )
}

fn bare_repo(data: &Path, owner: &str, repo: &str) -> PathBuf {
    data.join("dp-repos")
        .join(owner)
        .join(repo)
        .join("repo.git")
}

fn tar_members(archive: &Path) -> Vec<String> {
    let out = Command::new("tar")
        .arg("-tf")
        .arg(archive)
        .output()
        .expect("tar -tf");
    assert!(out.status.success(), "tar -tf failed");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect()
}

/// Write a POSIX `GIT_SSH_COMMAND` helper that emulates OpenSSH
/// `ForceCommand`: the last argv element is the remote command string.
fn write_ssh_helper(dir: &Path, data: &Path, cp_url: &str, internal: &str) -> PathBuf {
    let helper = dir.join("ssh-helper.sh");
    let graftd = graftd_bin().display().to_string();
    let content = format!(
        "#!/bin/sh\n\
         last=\"\"\n\
         for a in \"$@\"; do last=\"$a\"; done\n\
         case \"$last\" in\n\
           git-upload-pack*|git-receive-pack*|git-upload-archive*|git\\ upload-pack*|git\\ receive-pack*|git\\ upload-archive*)\n\
             export SSH_ORIGINAL_COMMAND=\"$last\"\n\
             exec {graftd} ssh-serve --data-dir {data} --cp-url {cp_url} \\\n\
               --internal-token {internal} --auth-mode strict --token \"$GRAFT_SSH_TOKEN\"\n\
             ;;\n\
           *)\n\
             exit 0\n\
             ;;\n\
         esac\n",
        graftd = graftd,
        data = data.display(),
        cp_url = cp_url,
        internal = internal
    );
    fs::write(&helper, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&helper).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&helper, perms).unwrap();
    }
    helper
}

fn ssh_git(helper: &Path, token: &str, cwd: &Path, args: &[&str]) -> std::process::Output {
    git_base()
        .current_dir(cwd)
        .args(args)
        .env("GIT_SSH_COMMAND", helper)
        .env("GRAFT_SSH_TOKEN", token)
        .output()
        .expect("run ssh git")
}

/// Live SSE event collector running on a background thread.
struct SseCollector {
    events: Arc<Mutex<Vec<String>>>,
}

impl SseCollector {
    fn start(addr: SocketAddr, token: &str, path: &str) -> Self {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let url_path = path.to_string();
        let tok = token.to_string();
        thread::spawn(move || {
            let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(5)) else {
                return;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
            let req = format!(
                "GET {url_path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {tok}\r\n\
                 Accept: text/event-stream\r\nConnection: close\r\n\r\n"
            );
            if stream.write_all(req.as_bytes()).is_err() {
                return;
            }
            let mut buf = [0u8; 4096];
            let mut text = String::new();
            loop {
                match stream.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        text.push_str(&String::from_utf8_lossy(&buf[..n]));
                        while let Some(pos) = text.find('\n') {
                            let line = text[..pos].trim_end_matches('\r').to_string();
                            text.drain(..=pos);
                            if let Some(name) = line.strip_prefix("event:") {
                                let name = name.trim().to_string();
                                if !name.is_empty() {
                                    sink.lock().unwrap().push(name);
                                }
                            }
                        }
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
        Self { events }
    }

    fn wait_for(&self, name: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if self.events.lock().unwrap().iter().any(|e| e == name) {
                return true;
            }
            thread::sleep(Duration::from_millis(40));
        }
        self.events.lock().unwrap().iter().any(|e| e == name)
    }
}

/// Parse an RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) to seconds.
fn rfc3339_secs(s: &str) -> i64 {
    let b = s.as_bytes();
    let num =
        |i: usize, n: usize| -> i64 { std::str::from_utf8(&b[i..i + n]).unwrap().parse().unwrap() };
    let year = num(0, 4);
    let mon = num(5, 2);
    let day = num(8, 2);
    let hour = num(11, 2);
    let min = num(14, 2);
    let sec = num(17, 2);
    // Howard Hinnant days-from-civil.
    let y = if mon <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y / 400 } else { (y - 399) / 400 };
    let yoe = y - era * 400;
    let doy = (153 * (if mon > 2 { mon - 3 } else { mon + 9 }) + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    days * 86_400 + hour * 3600 + min * 60 + sec
}

fn spawn_aio(
    scratch: &ScratchDir,
    tokens_file: &Path,
    internal: &str,
    extra: &[&str],
) -> (SocketAddr, PathBuf, DaemonGuard) {
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let log = scratch.path().join("graftd.log");
    let mut args = vec![
        "--role".to_string(),
        "all-in-one".to_string(),
        "--listen".to_string(),
        addr.to_string(),
        "--data-dir".to_string(),
        data.to_string_lossy().to_string(),
        "--tokens-file".to_string(),
        tokens_file.to_string_lossy().to_string(),
        "--auth-mode".to_string(),
        "strict".to_string(),
        "--internal-token".to_string(),
        internal.to_string(),
        "--maintenance-interval".to_string(),
        "0".to_string(),
    ];
    for e in extra {
        args.push((*e).to_string());
    }
    let guard = DaemonGuard::spawn(&args, addr, log);
    (addr, data, guard)
}

// ---------------------------------------------------------------------------
// Deliverable 4.1 — Issue #10 SSH transport + virtual refs
// ---------------------------------------------------------------------------

#[test]
fn test_issue10_ssh_git_transport_serve_and_virtual_refs() {
    let scratch = ScratchDir::new("issue10-ssh");
    let internal = "link2-ssh-internal-token";
    let tokens = [
        TokenSpec {
            id: "admin",
            raw: "link2-ssh-admin-0001",
            login: "link2-ssh-admin",
            kind: "human",
            role: "admin",
            agent_id: "",
        },
        TokenSpec {
            id: "reader",
            raw: "link2-ssh-reader-0002",
            login: "link2-ssh-reader",
            kind: "human",
            role: "read",
            agent_id: "",
        },
        TokenSpec {
            id: "writer",
            raw: "link2-ssh-writer-0003",
            login: "link2-ssh-writer",
            kind: "agent",
            role: "write",
            agent_id: "ssh-writer-agent",
        },
    ];
    let tokens_file = write_tokens_file(scratch.path(), &tokens);
    let (addr, data, _guard) = spawn_aio(&scratch, &tokens_file, internal, &[]);
    let cp_url = format!("http://{addr}");

    let (code, created) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(tokens[0].raw),
        Some(&json!({
            "owner": "link2",
            "name": "ssh",
            "default_branch": "main",
            "mode": "primary"
        })),
    );
    assert_eq!(code, 201, "create repo: {created}");

    // Seed main over real Smart HTTP with the writer token.
    let seed = scratch.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "link2"]);
    git_ok(&seed, &["config", "user.email", "link2@localhost"]);
    fs::write(seed.join("README.md"), "# link2 ssh\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "initial main"]);
    let writer_http = http_repo_url(addr, "link2", "ssh", tokens[2].raw);
    git_ok(&seed, &["remote", "add", "origin", &writer_http]);
    git_ok(&seed, &["push", "-u", "origin", "main"]);

    // Build a hidden artifacts ref in the managed bare repo.
    let artifact_work = scratch.path().join("artifact");
    fs::create_dir_all(&artifact_work).unwrap();
    git_ok(&artifact_work, &["init", "-b", "main"]);
    git_ok(&artifact_work, &["config", "user.name", "link2"]);
    git_ok(&artifact_work, &["config", "user.email", "link2@localhost"]);
    fs::write(artifact_work.join("secret.txt"), "TOP-SECRET\n").unwrap();
    git_ok(&artifact_work, &["add", "."]);
    git_ok(&artifact_work, &["commit", "-m", "secret artifact"]);
    let secret_oid = git_ok(&artifact_work, &["rev-parse", "HEAD"]);
    let bare = bare_repo(&data, "link2", "ssh");
    // Bring the artifact object into the managed ODB via a local fetch (no
    // receive-pack hooks, so no Change is minted ahead of the SSH push).
    git_ok(
        scratch.path(),
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "fetch",
            artifact_work.to_str().unwrap(),
            "HEAD",
        ],
    );
    git_ok(
        scratch.path(),
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "update-ref",
            "refs/heads/artifacts/secret",
            &secret_oid,
        ],
    );

    let helper = write_ssh_helper(scratch.path(), &data, &cp_url, internal);

    // (a) Default view hides the secret; /all reveals it.
    let ls_default = ssh_git(
        &helper,
        tokens[2].raw,
        scratch.path(),
        &["ls-remote", "ssh://graft/link2/ssh.git"],
    );
    assert!(ls_default.status.success(), "default ls-remote failed");
    let default_listing = String::from_utf8_lossy(&ls_default.stdout);
    assert!(default_listing.contains("refs/heads/main"));
    assert!(
        !default_listing.contains("refs/heads/artifacts/secret"),
        "default view must hide artifact: {default_listing}"
    );
    let ls_all = ssh_git(
        &helper,
        tokens[2].raw,
        scratch.path(),
        &["ls-remote", "ssh://graft/all/link2/ssh.git"],
    );
    assert!(ls_all.status.success(), "/all ls-remote failed");
    let all_listing = String::from_utf8_lossy(&ls_all.stdout);
    assert!(
        all_listing.contains("refs/heads/artifacts/secret"),
        "/all must reveal artifact: {all_listing}"
    );

    // (b) Clone over SSH, commit, push HEAD:refs/for/main -> Change via proc.
    let clone = scratch.path().join("clone");
    fs::create_dir_all(&clone).unwrap();
    let cloned = ssh_git(
        &helper,
        tokens[2].raw,
        scratch.path(),
        &[
            "clone",
            "-q",
            "ssh://graft/link2/ssh.git",
            clone.to_str().unwrap(),
        ],
    );
    assert!(
        cloned.status.success(),
        "ssh clone failed: {}",
        String::from_utf8_lossy(&cloned.stderr)
    );
    git_ok(&clone, &["config", "user.name", "link2-writer"]);
    git_ok(&clone, &["config", "user.email", "w@localhost"]);
    fs::write(clone.join("feature.txt"), "ssh feature\n").unwrap();
    git_ok(&clone, &["add", "feature.txt"]);
    git_ok(&clone, &["commit", "-m", "ssh feature change"]);
    let push = ssh_git(
        &helper,
        tokens[2].raw,
        &clone,
        &["push", "origin", "HEAD:refs/for/main"],
    );
    let push_err = String::from_utf8_lossy(&push.stderr).to_string();
    assert!(
        push.status.success(),
        "ssh refs/for push failed: {push_err}"
    );
    assert!(
        push_err.contains("queued #1"),
        "expected Change #1: {push_err}"
    );
    let (code, changes) = api_json(
        addr,
        "GET",
        "/api/v1/repos/link2/ssh/changes",
        Some(tokens[0].raw),
        None,
    );
    assert_eq!(code, 200);
    let arr = changes.as_array().expect("changes array");
    assert!(
        arr.iter()
            .any(|c| c["number"] == 1 && c["author"]["login"] == "link2-ssh-writer"),
        "Change #1 must exist via proc-receive: {changes}"
    );

    // (c) git archive --remote over SSH yields a valid tar with the file.
    let tar_path = scratch.path().join("ssh-main.tar");
    let arch = ssh_git(
        &helper,
        tokens[1].raw,
        &clone,
        &[
            "archive",
            "--remote=ssh://graft/link2/ssh.git",
            "main",
            "-o",
            tar_path.to_str().unwrap(),
        ],
    );
    assert!(
        arch.status.success(),
        "ssh archive failed: {}",
        String::from_utf8_lossy(&arch.stderr)
    );
    let members = tar_members(&tar_path);
    assert!(
        members.iter().any(|m| m == "README.md"),
        "tar members: {members:?}"
    );

    // (d) Unauthorized token fails closed on ls-remote.
    let bad = ssh_git(
        &helper,
        "not-a-real-token",
        scratch.path(),
        &["ls-remote", "ssh://graft/link2/ssh.git"],
    );
    assert!(!bad.status.success(), "bad token ls-remote must fail");

    // Read-only token on git-receive-pack must be rejected (Write required).
    fs::write(clone.join("ro-attempt.txt"), "x\n").unwrap();
    git_ok(&clone, &["add", "ro-attempt.txt"]);
    git_ok(&clone, &["commit", "-m", "read only attempt"]);
    let ro_push = ssh_git(
        &helper,
        tokens[1].raw,
        &clone,
        &["push", "origin", "HEAD:refs/for/main"],
    );
    assert!(
        !ro_push.status.success(),
        "read token receive-pack must fail"
    );
    let ro_err = String::from_utf8_lossy(&ro_push.stderr).to_lowercase();
    assert!(
        ro_err.contains("403") || ro_err.contains("denied") || ro_err.contains("insufficient"),
        "expected authorization denial: {ro_err}"
    );

    // Malicious SSH_ORIGINAL_COMMAND values fail closed (real ssh-serve entry).
    let graftd = graftd_bin();
    for malicious in ["rm -rf /", "git-upload-pack '../etc'"] {
        let out = Command::new(&graftd)
            .arg("ssh-serve")
            .arg("--data-dir")
            .arg(&data)
            .arg("--cp-url")
            .arg(&cp_url)
            .arg("--internal-token")
            .arg(internal)
            .arg("--token")
            .arg(tokens[2].raw)
            .env("SSH_ORIGINAL_COMMAND", malicious)
            .output()
            .expect("run ssh-serve");
        assert!(
            !out.status.success(),
            "malicious command must fail: {malicious:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Deliverable 4.2 — Issue #31 boundary / enforcement / renew / auto-release
// ---------------------------------------------------------------------------

#[test]
fn test_issue31_lease_boundary_overlap_enforcement_and_auto_release() {
    let scratch = ScratchDir::new("issue31-lease");
    let internal = "link2-lease-internal";
    let tokens = [
        TokenSpec {
            id: "admin",
            raw: "link2-lease-admin-0001",
            login: "link2-lease-admin",
            kind: "human",
            role: "admin",
            agent_id: "",
        },
        TokenSpec {
            id: "agent-a",
            raw: "link2-lease-agent-a-0002",
            login: "agent-a",
            kind: "agent",
            role: "write",
            agent_id: "agent-a",
        },
        TokenSpec {
            id: "agent-b",
            raw: "link2-lease-agent-b-0003",
            login: "agent-b",
            kind: "agent",
            role: "write",
            agent_id: "agent-b",
        },
    ];
    let tokens_file = write_tokens_file(scratch.path(), &tokens);
    let (addr, _data, _guard) = spawn_aio(&scratch, &tokens_file, internal, &[]);

    // Repo with repo-level enforce_on_push.
    let (code, created) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(tokens[0].raw),
        Some(&json!({
            "owner": "link31",
            "name": "lease",
            "default_branch": "main",
            "mode": "primary",
            "lease_enforcement": "enforce_on_push"
        })),
    );
    assert_eq!(code, 201, "create enforced repo: {created}");
    assert_eq!(created["lease_enforcement"], "enforce_on_push");

    // Seed initial main with the directory structure.
    let seed = scratch.path().join("seed");
    fs::create_dir_all(seed.join("server/internal/api")).unwrap();
    fs::create_dir_all(seed.join("server/internal/apiclient")).unwrap();
    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "seed"]);
    git_ok(&seed, &["config", "user.email", "seed@localhost"]);
    fs::write(seed.join("README.md"), "# lease\n").unwrap();
    fs::write(seed.join("server/internal/api/README.md"), "api\n").unwrap();
    fs::write(
        seed.join("server/internal/apiclient/README.md"),
        "apiclient\n",
    )
    .unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "initial"]);
    let admin_http = http_repo_url(addr, "link31", "lease", tokens[0].raw);
    git_ok(&seed, &["remote", "add", "origin", &admin_http]);
    git_ok(&seed, &["push", "-u", "origin", "main"]);

    // Live SSE stream for the repo.
    let sse = SseCollector::start(addr, tokens[0].raw, "/api/v1/repos/link31/lease/events");
    thread::sleep(Duration::from_millis(300));

    // (a) agent-a acquires server/internal/api -> 201 + lease.acquired SSE.
    let (code, lease_a) = api_json(
        addr,
        "POST",
        "/api/v1/repos/link31/lease/leases",
        Some(tokens[1].raw),
        Some(&json!({
            "scope_kind": "path_prefix",
            "scope_value": "server/internal/api",
            "ttl_seconds": 3600
        })),
    );
    assert_eq!(code, 201, "agent-a acquire api: {lease_a}");
    let lease_a_id = lease_a["id"].as_str().unwrap().to_string();
    let exp_a = lease_a["expires_at"].as_str().unwrap().to_string();
    assert!(
        sse.wait_for("lease.acquired", Duration::from_secs(5)),
        "lease.acquired SSE"
    );

    // (b) agent-b acquires server/internal/apiclient -> 201 (no false collision).
    let (code, lease_b) = api_json(
        addr,
        "POST",
        "/api/v1/repos/link31/lease/leases",
        Some(tokens[2].raw),
        Some(&json!({
            "scope_kind": "path_prefix",
            "scope_value": "server/internal/apiclient",
            "ttl_seconds": 3600
        })),
    );
    assert_eq!(code, 201, "apiclient must not collide with api: {lease_b}");

    // (c) agent-b acquires server/internal/api/sub -> 409 (true overlap).
    let (code, conflict) = api_json(
        addr,
        "POST",
        "/api/v1/repos/link31/lease/leases",
        Some(tokens[2].raw),
        Some(&json!({
            "scope_kind": "path_prefix",
            "scope_value": "server/internal/api/sub",
            "ttl_seconds": 3600
        })),
    );
    assert_eq!(code, 409, "api/sub must conflict: {conflict}");

    // (d) agent-a renews -> 200, expires_at increases, lease.renewed SSE.
    let (code, renewed) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/link31/lease/leases/{lease_a_id}/renew"),
        Some(tokens[1].raw),
        Some(&json!({"ttl_seconds": 7200})),
    );
    assert_eq!(code, 200, "renew: {renewed}");
    let exp_new = renewed["expires_at"].as_str().unwrap();
    assert!(
        rfc3339_secs(exp_new) > rfc3339_secs(&exp_a),
        "expires_at must increase: {exp_a} -> {exp_new}"
    );
    assert!(
        sse.wait_for("lease.renewed", Duration::from_secs(5)),
        "lease.renewed SSE"
    );

    // agent-b cannot renew agent-a's lease -> 403.
    let (code, forbidden) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/link31/lease/leases/{lease_a_id}/renew"),
        Some(tokens[2].raw),
        Some(&json!({"ttl_seconds": 7200})),
    );
    assert_eq!(code, 403, "holder mismatch renew must be 403: {forbidden}");

    // Separate clones for each principal, both based on remote main.
    let work_b = scratch.path().join("work-b");
    fs::create_dir_all(&work_b).unwrap();
    git_ok(&work_b, &["init", "-b", "main"]);
    git_ok(&work_b, &["config", "user.name", "agent-b"]);
    git_ok(&work_b, &["config", "user.email", "b@localhost"]);
    git_ok(
        &work_b,
        &[
            "remote",
            "add",
            "origin",
            &http_repo_url(addr, "link31", "lease", tokens[2].raw),
        ],
    );
    git_ok(&work_b, &["fetch", "origin", "main"]);
    git_ok(&work_b, &["reset", "--hard", "origin/main"]);

    let work_a = scratch.path().join("work-a");
    fs::create_dir_all(&work_a).unwrap();
    git_ok(&work_a, &["init", "-b", "main"]);
    git_ok(&work_a, &["config", "user.name", "agent-a"]);
    git_ok(&work_a, &["config", "user.email", "a@localhost"]);
    git_ok(
        &work_a,
        &[
            "remote",
            "add",
            "origin",
            &http_repo_url(addr, "link31", "lease", tokens[1].raw),
        ],
    );
    git_ok(&work_a, &["fetch", "origin", "main"]);
    git_ok(&work_a, &["reset", "--hard", "origin/main"]);

    // (e) agent-b touches apiclient/foo.go -> SUCCEEDS (boundary-safe).
    fs::write(
        work_b.join("server/internal/apiclient/foo.go"),
        "package apiclient\n",
    )
    .unwrap();
    git_ok(&work_b, &["add", "."]);
    git_ok(&work_b, &["commit", "-m", "apiclient work"]);
    let push_e = git_out(&work_b, &["push", "origin", "HEAD:refs/for/main"]);
    assert!(
        push_e.status.success(),
        "apiclient push must succeed: {}",
        String::from_utf8_lossy(&push_e.stderr)
    );

    // (f) agent-b touches api/bar.go WITHOUT strict-lease -> HARD REJECTED by
    // repo-level enforce_on_push.
    fs::write(work_b.join("server/internal/api/bar.go"), "package api\n").unwrap();
    git_ok(&work_b, &["add", "."]);
    git_ok(&work_b, &["commit", "-m", "api trespass"]);
    let push_f = git_out(&work_b, &["push", "origin", "HEAD:refs/for/main"]);
    assert!(!push_f.status.success(), "api push must be rejected");
    let err_f = String::from_utf8_lossy(&push_f.stderr);
    assert!(
        err_f.contains("REJECT") && err_f.contains("lease conflict"),
        "expected lease conflict rejection: {err_f}"
    );

    // (g) agent-a touches api/ok.go with its own lease -> SUCCEEDS.
    fs::write(work_a.join("server/internal/api/ok.go"), "package api\n").unwrap();
    git_ok(&work_a, &["add", "."]);
    git_ok(&work_a, &["commit", "-m", "api owner work"]);
    let push_g = git_out(
        &work_a,
        &[
            "push",
            "-o",
            &format!("lease={lease_a_id}"),
            "origin",
            "HEAD:refs/for/main",
        ],
    );
    assert!(
        push_g.status.success(),
        "lease owner push must succeed: {}",
        String::from_utf8_lossy(&push_g.stderr)
    );

    // Find agent-a's change and land it with an admin/maintainer token.
    let (code, changes) = api_json(
        addr,
        "GET",
        "/api/v1/repos/link31/lease/changes",
        Some(tokens[0].raw),
        None,
    );
    assert_eq!(code, 200);
    let agent_a_change = changes
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["author"]["login"] == "agent-a")
        .max_by_key(|c| c["number"].as_i64().unwrap_or(0))
        .expect("agent-a change");
    let change_num = agent_a_change["number"].as_i64().unwrap();
    let (code, landed) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/link31/lease/changes/{change_num}/land"),
        Some(tokens[0].raw),
        Some(&json!({})),
    );
    assert_eq!(code, 200, "land agent-a change: {landed}");

    // The api lease must be auto-released.
    let (code, leases) = api_json(
        addr,
        "GET",
        "/api/v1/repos/link31/lease/leases",
        Some(tokens[0].raw),
        None,
    );
    assert_eq!(code, 200);
    let active_ids: HashSet<String> = leases
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|l| l["id"].as_str().map(str::to_string))
        .collect();
    assert!(
        !active_ids.contains(&lease_a_id),
        "agent-a api lease must be auto-released after land; active={active_ids:?}"
    );
    assert!(
        sse.wait_for("lease.released", Duration::from_secs(6)),
        "lease.released SSE after land"
    );

    // agent-b can now acquire server/internal/api.
    let (code, acquired) = api_json(
        addr,
        "POST",
        "/api/v1/repos/link31/lease/leases",
        Some(tokens[2].raw),
        Some(&json!({
            "scope_kind": "path_prefix",
            "scope_value": "server/internal/api",
            "ttl_seconds": 3600
        })),
    );
    assert_eq!(
        code, 201,
        "agent-b should acquire api after release: {acquired}"
    );
}

#[test]
fn hidden_refs_for_push_rejected_over_git_smart_http() {
    let scratch = ScratchDir::new("hidden-refs-for");
    let tokens = [TokenSpec {
        id: "admin",
        raw: "hidden-refs-for-admin-0001",
        login: "admin",
        kind: "human",
        role: "admin",
        agent_id: "",
    }];
    let tokens_file = write_tokens_file(scratch.path(), &tokens);
    let (addr, _data, _guard) = spawn_aio(&scratch, &tokens_file, "hidden-internal", &[]);

    let (code, created) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(tokens[0].raw),
        Some(&json!({
            "owner": "sec",
            "name": "hidden",
            "default_branch": "main",
            "mode": "primary",
            "hide_ref_prefixes": ["refs/heads/artifacts/"]
        })),
    );
    assert_eq!(code, 201, "create hidden repo: {created}");

    let work = scratch.path().join("work");
    fs::create_dir_all(&work).unwrap();
    git_ok(&work, &["init", "-b", "main"]);
    git_ok(&work, &["config", "user.name", "admin"]);
    git_ok(&work, &["config", "user.email", "admin@localhost"]);
    fs::write(work.join("README.md"), "init\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "initial"]);
    let url = http_repo_url(addr, "sec", "hidden", tokens[0].raw);
    git_ok(&work, &["remote", "add", "origin", &url]);
    git_ok(&work, &["push", "-u", "origin", "main"]);

    fs::write(work.join("payload.txt"), "secret\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "hidden target attempt"]);
    let push_out = git_out(
        &work,
        &["push", "origin", "HEAD:refs/for/artifacts/internal"],
    );
    assert!(
        !push_out.status.success(),
        "push to hidden refs/for/artifacts/internal must be rejected"
    );
    let stderr = String::from_utf8_lossy(&push_out.stderr);
    assert!(
        stderr.contains("REJECT") || stderr.contains("reserved or hidden namespace"),
        "expected hidden namespace rejection message: {stderr}"
    );
    let (c_code, changes) = api_json(
        addr,
        "GET",
        "/api/v1/repos/sec/hidden/changes",
        Some(tokens[0].raw),
        None,
    );
    assert_eq!(c_code, 200);
    assert!(
        changes.as_array().unwrap().is_empty(),
        "rejected hidden refs/for push must not create a change: {changes}"
    );
}
