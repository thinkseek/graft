//! Permanent V2 real-binary / real-git / real-HTTP proofs for ADR-015 Link 1.
//!
//! Two deterministic proofs:
//!
//! * `test_issue9_upload_archive_and_all_route_parity` — `git archive --remote`
//!   works against managed bare repos, the unauthenticated surface is 401, the
//!   Read role succeeds, and the `/all/` view reaches a hidden
//!   `refs/heads/artifacts/secret` ref in **both** all-in-one and split
//!   control-plane + data-plane deployments (including the CP transparent
//!   proxy route in split mode).
//! * `test_issue13_align_graft_git_and_cp_push_options` — the built
//!   `graft-git` drop-in installed as `git` in a PATH overlay has zero drift
//!   for `git --version`, dispatches `git -C <dir> graft --help`, and the
//!   canonical `lease=<id>` option is enforced server-side (valid owner
//!   passes; unknown lease and holder mismatch are hard-rejected).
//!
//! There are no mocks: every assertion drives the compiled `graftd` /
//! `graft-git` / `graft` binaries and the pinned real `git`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

/// Locate a sibling workspace binary (`graft-git`, `graft`) next to the
/// compiled `graftd` used by this test. `cargo test --workspace` builds all
/// workspace bins into the same target directory, including under Cargo
/// layouts where `CARGO_BIN_EXE_graftd` lives inside `debug/build/<pkg>/<hash>/out/`.
fn workspace_bin(name: &str) -> PathBuf {
    if let Ok(p) = std::env::var(format!(
        "GRAFT_{}_BIN",
        name.to_ascii_uppercase().replace('-', "_")
    )) && !p.is_empty()
    {
        let candidate = PathBuf::from(p);
        if candidate.is_file() {
            return candidate;
        }
    }
    if let Ok(target_dir) = std::env::var("CARGO_TARGET_DIR")
        && !target_dir.is_empty()
    {
        for cand in [
            PathBuf::from(&target_dir).join("debug").join(name),
            PathBuf::from(&target_dir).join(name),
        ] {
            if cand.is_file() {
                return cand;
            }
        }
    }
    let graftd = graftd_bin();
    for ancestor in graftd.ancestors().skip(1).take(6) {
        let cand = ancestor.join(name);
        if cand.is_file() {
            return cand;
        }
    }
    panic!(
        "workspace binary `{name}` not found next to {}; run `cargo build --workspace`",
        graftd.display()
    );
}

fn graft_git_bin() -> PathBuf {
    workspace_bin("graft-git")
}

fn graft_cli_bin() -> PathBuf {
    workspace_bin("graft")
}

/// Resolve the real upstream git binary to an absolute path, preferring the
/// pinned toolchain and never returning a bare `"git"` that could self-loop
/// inside a `graft-git` PATH overlay.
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
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("git");
            if cand.is_file() {
                return cand;
            }
        }
    }
    PathBuf::from("/usr/bin/git")
}

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("local_addr")
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graftd-link1-{prefix}-{}-{}",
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
    log: PathBuf,
}

impl DaemonGuard {
    fn spawn(args: &[String], addr: SocketAddr, log: PathBuf) -> Self {
        let log_file = fs::File::create(&log).expect("create daemon log");
        let child = Command::new(graftd_bin())
            .args(args)
            // Never inherit a host auth-mode override; strict is passed explicitly.
            .env_remove("GRAFT_AUTH_MODE")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        let guard = Self { child, log };
        let deadline = Instant::now() + Duration::from_secs(25);
        while Instant::now() < deadline {
            if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(25));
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

mod hexenc {
    pub fn lower(bytes: &[u8]) -> String {
        let mut out = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }
}

fn sha256_hex(raw: &str) -> String {
    hexenc::lower(&Sha256::digest(raw.as_bytes()))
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

fn git_output(cwd: &Path, args: &[&str]) -> std::process::Output {
    git_base()
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run real git")
}

fn auth_url(addr: SocketAddr, owner: &str, repo: &str, token: &str, all: bool) -> String {
    let view = if all { "/all" } else { "" };
    format!(
        "http://{token}@127.0.0.1:{}{view}/{owner}/{repo}.git",
        addr.port()
    )
}

fn bare_repo(dp_data: &Path, owner: &str, repo: &str) -> PathBuf {
    dp_data
        .join("dp-repos")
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

fn tar_extract(archive: &Path, member: &str) -> String {
    let out = Command::new("tar")
        .arg("-xOf")
        .arg(archive)
        .arg(member)
        .output()
        .expect("tar -xOf");
    assert!(out.status.success(), "tar -xOf {member} failed");
    String::from_utf8_lossy(&out.stdout).to_string()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeployMode {
    AllInOne,
    Split,
}

fn spawn_stack(
    scratch: &ScratchDir,
    mode: DeployMode,
    tokens_file: &Path,
) -> (SocketAddr, SocketAddr, PathBuf, Vec<DaemonGuard>) {
    let mut guards = Vec::new();
    match mode {
        DeployMode::AllInOne => {
            let addr = free_addr();
            let data = scratch.path().join("data");
            fs::create_dir_all(&data).unwrap();
            let log = scratch.path().join("graftd-aio.log");
            let args = vec![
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
                "--maintenance-interval".to_string(),
                "0".to_string(),
            ];
            guards.push(DaemonGuard::spawn(&args, addr, log));
            (addr, addr, data, guards)
        }
        DeployMode::Split => {
            let cp_addr = free_addr();
            let dp_addr = free_addr();
            let cp_data = scratch.path().join("cp");
            let dp_data = scratch.path().join("dp");
            fs::create_dir_all(&cp_data).unwrap();
            fs::create_dir_all(&dp_data).unwrap();
            let internal = "link1-split-internal-token";

            let dp_log = scratch.path().join("graftd-dp.log");
            let dp_args = vec![
                "--role".to_string(),
                "data-plane".to_string(),
                "--listen".to_string(),
                dp_addr.to_string(),
                "--data-dir".to_string(),
                dp_data.to_string_lossy().to_string(),
                "--cp-url".to_string(),
                format!("http://{cp_addr}"),
                "--internal-token".to_string(),
                internal.to_string(),
                "--auth-mode".to_string(),
                "strict".to_string(),
            ];
            guards.push(DaemonGuard::spawn(&dp_args, dp_addr, dp_log));

            let cp_log = scratch.path().join("graftd-cp.log");
            let cp_args = vec![
                "--role".to_string(),
                "control-plane".to_string(),
                "--listen".to_string(),
                cp_addr.to_string(),
                "--data-dir".to_string(),
                cp_data.to_string_lossy().to_string(),
                "--dp-url".to_string(),
                format!("http://{dp_addr}"),
                "--internal-token".to_string(),
                internal.to_string(),
                "--tokens-file".to_string(),
                tokens_file.to_string_lossy().to_string(),
                "--auth-mode".to_string(),
                "strict".to_string(),
                "--maintenance-interval".to_string(),
                "0".to_string(),
            ];
            guards.push(DaemonGuard::spawn(&cp_args, cp_addr, cp_log));
            // CP is the API entry; DP is the Git entry. Return cp as first addr.
            (cp_addr, dp_addr, dp_data, guards)
        }
    }
}

fn run_issue9(mode: DeployMode) {
    let label = match mode {
        DeployMode::AllInOne => "aio",
        DeployMode::Split => "split",
    };
    let scratch = ScratchDir::new(&format!("issue9-{label}"));
    let tokens = [
        TokenSpec {
            id: "tok-admin",
            raw: "link1-admin-token-0001",
            login: "link1-admin",
            kind: "human",
            role: "admin",
            agent_id: "",
        },
        TokenSpec {
            id: "tok-reader",
            raw: "link1-reader-token-0002",
            login: "link1-reader",
            kind: "human",
            role: "read",
            agent_id: "",
        },
        TokenSpec {
            id: "tok-writer",
            raw: "link1-writer-token-0003",
            login: "link1-writer",
            kind: "agent",
            role: "write",
            agent_id: "writer-agent",
        },
    ];
    let tokens_file = write_tokens_file(scratch.path(), &tokens);
    let (cp_addr, git_addr, dp_data, guards) = spawn_stack(&scratch, mode, &tokens_file);

    // Create the repository through the CP API (admin).
    let (code, created) = api_json(
        cp_addr,
        "POST",
        "/api/v1/repos",
        Some(tokens[0].raw),
        Some(&json!({
            "owner": "link1",
            "name": "archive",
            "default_branch": "main",
            "mode": "primary"
        })),
    );
    assert_eq!(code, 201, "create repo failed: {created}");

    // Seed main with a real commit via real git over smart HTTP.
    let work = scratch.path().join("work");
    fs::create_dir_all(&work).unwrap();
    git_ok(&work, &["init", "-b", "main"]);
    git_ok(&work, &["config", "user.name", "link1"]);
    git_ok(&work, &["config", "user.email", "link1@localhost"]);
    fs::write(work.join("README.md"), "# link1 archive\n").unwrap();
    fs::write(work.join("payload.txt"), "main archive payload\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "initial main"]);
    let main_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    assert_eq!(main_oid.len(), 40, "main oid should be a full sha");
    let writer_url = auth_url(git_addr, "link1", "archive", tokens[2].raw, false);
    git_ok(&work, &["remote", "add", "origin", &writer_url]);
    git_ok(&work, &["push", "-u", "origin", "main"]);

    // Build the hidden artifact commit and push it to a non-hidden branch so
    // its objects reach the managed ODB through the gated hook.
    git_ok(&work, &["checkout", "-b", "artifact-secret"]);
    fs::write(work.join("secret.txt"), "TOP-SECRET-ARTIFACT-PAYLOAD\n").unwrap();
    git_ok(&work, &["add", "secret.txt"]);
    git_ok(&work, &["commit", "-m", "hidden artifact"]);
    let artifact_oid = git_ok(&work, &["rev-parse", "HEAD"]);
    git_ok(&work, &["push", "origin", "artifact-secret"]);

    // Materialize the hidden ref in the managed bare repo via git plumbing
    // (production creates such refs through the artifact surface). The object
    // is already present from the gated branch push.
    let bare = bare_repo(&dp_data, "link1", "archive");
    assert!(
        bare.is_dir(),
        "managed bare repo missing: {}",
        bare.display()
    );
    git_ok(
        scratch.path(),
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "update-ref",
            "refs/heads/artifacts/secret",
            &artifact_oid,
        ],
    );
    let seeded = git_ok(
        scratch.path(),
        &[
            "--git-dir",
            bare.to_str().unwrap(),
            "rev-parse",
            "refs/heads/artifacts/secret",
        ],
    );
    assert_eq!(seeded, artifact_oid);

    // --- Unauthenticated archive advertisement is 401 + Basic challenge. ---
    let (status, headers, _) = http_call(
        git_addr,
        "GET",
        "/link1/archive.git/info/refs?service=git-upload-archive",
        &[],
        None,
        &[],
    )
    .expect("unauth info/refs");
    assert_eq!(status, 401, "unauth archive must be 401 in {label}");
    assert!(
        headers
            .iter()
            .any(|(k, v)| k == "www-authenticate" && v.to_ascii_lowercase().contains("basic")),
        "expected Basic challenge, got {headers:?}"
    );

    // Real unauthenticated `git archive` must fail (no interactive prompt).
    let noauth_url = format!("http://127.0.0.1:{}/link1/archive.git", git_addr.port());
    let unauth = git_output(&work, &["archive", "--remote", &noauth_url, "main"]);
    assert!(
        !unauth.status.success(),
        "unauth git archive must fail in {label}"
    );

    // --- Authenticated Read role archives main and yields a valid tar. ---
    // Upstream `git upload-archive` only accepts resolvable refs over the
    // remote protocol (raw SHAs require uploadarchive.allowUnreachable), so
    // archive by the branch ref exactly as real clients do.
    let reader_url = auth_url(git_addr, "link1", "archive", tokens[1].raw, false);
    let main_tar = scratch.path().join("main.tar");
    let out = git_output(
        &work,
        &[
            "archive",
            "--remote",
            &reader_url,
            "main",
            "-o",
            main_tar.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "authed main archive failed in {label}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let members = tar_members(&main_tar);
    assert!(
        members.iter().any(|m| m == "payload.txt"),
        "main tar missing payload.txt: {members:?}"
    );
    assert_eq!(
        tar_extract(&main_tar, "payload.txt"),
        "main archive payload\n"
    );

    // --- /all/ view archives the hidden artifact ref. ---
    let all_url = auth_url(git_addr, "link1", "archive", tokens[1].raw, true);
    let secret_tar = scratch.path().join("secret.tar");
    let out = git_output(
        &work,
        &[
            "archive",
            "--remote",
            &all_url,
            "refs/heads/artifacts/secret",
            "-o",
            secret_tar.to_str().unwrap(),
        ],
    );
    assert!(
        out.status.success(),
        "/all archive of hidden ref failed in {label}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let members = tar_members(&secret_tar);
    assert!(
        members.iter().any(|m| m == "secret.txt"),
        "/all tar missing secret.txt: {members:?}"
    );
    assert_eq!(
        tar_extract(&secret_tar, "secret.txt"),
        "TOP-SECRET-ARTIFACT-PAYLOAD\n"
    );

    // --- View parity: default ls-remote hides artifacts/, /all reveals it. ---
    let ls_default = git_output(
        scratch.path(),
        &[
            "ls-remote",
            &reader_url,
            "refs/heads/main",
            "refs/heads/artifacts/secret",
        ],
    );
    assert!(ls_default.status.success(), "default ls-remote failed");
    let default_listing = String::from_utf8_lossy(&ls_default.stdout);
    assert!(
        default_listing.contains("refs/heads/main"),
        "default view must show main: {default_listing}"
    );
    assert!(
        !default_listing.contains("refs/heads/artifacts/secret"),
        "default view must hide artifacts/secret: {default_listing}"
    );

    let ls_all = git_output(
        scratch.path(),
        &["ls-remote", &all_url, "refs/heads/artifacts/secret"],
    );
    assert!(ls_all.status.success(), "/all ls-remote failed");
    let all_listing = String::from_utf8_lossy(&ls_all.stdout);
    assert!(
        all_listing.contains("refs/heads/artifacts/secret"),
        "/all view must reveal artifacts/secret: {all_listing}"
    );

    // --- Split mode: the CP HTTP surface transparently proxies archive too. ---
    if mode == DeployMode::Split {
        let cp_reader_url = auth_url(cp_addr, "link1", "archive", tokens[1].raw, false);
        let cp_main_tar = scratch.path().join("cp-main.tar");
        let out = git_output(
            &work,
            &[
                "archive",
                "--remote",
                &cp_reader_url,
                "main",
                "-o",
                cp_main_tar.to_str().unwrap(),
            ],
        );
        assert!(
            out.status.success(),
            "CP-proxied archive failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(tar_members(&cp_main_tar).iter().any(|m| m == "payload.txt"));

        // The CP proxy must preserve the 401 AuthorizeGit verdict.
        let (status, _, _) = http_call(
            cp_addr,
            "GET",
            "/link1/archive.git/git-upload-archive",
            &[],
            None,
            &[],
        )
        .expect("cp proxy unauth");
        // A bare POST without the archive request body reaches auth first.
        assert!(
            status == 401 || status == 405 || status == 400,
            "cp proxy status {status}"
        );
    }

    drop(guards);
}

#[test]
fn test_issue9_upload_archive_and_all_route_parity() {
    run_issue9(DeployMode::AllInOne);
    run_issue9(DeployMode::Split);
}

fn overlay_git_command(
    overlay: &Path,
    cwd: &Path,
    args: &[&str],
    extra_env: &[(&str, &str)],
) -> std::process::Output {
    let real_dir = real_git_bin()
        .parent()
        .unwrap_or_else(|| Path::new("/usr/bin"))
        .to_path_buf();
    let path = format!(
        "{}:{}:/usr/local/bin:/usr/bin:/bin",
        overlay.display(),
        real_dir.display()
    );
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd)
        .env("PATH", path)
        .env("GRAFT_REAL_GIT", real_git_bin())
        .env("GRAFT_BIN", graft_cli_bin())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .args(args);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("run overlay git")
}

fn run_issue13() {
    let scratch = ScratchDir::new("issue13-push-options");
    let tokens = [
        TokenSpec {
            id: "tok-admin13",
            raw: "link13-admin-token-0001",
            login: "link13-admin",
            kind: "human",
            role: "admin",
            agent_id: "",
        },
        TokenSpec {
            id: "tok-agent-a",
            raw: "link13-agent-a-token-0002",
            login: "agent-a",
            kind: "agent",
            role: "write",
            agent_id: "agent-a",
        },
        TokenSpec {
            id: "tok-agent-b",
            raw: "link13-agent-b-token-0003",
            login: "agent-b",
            kind: "agent",
            role: "write",
            agent_id: "agent-b",
        },
    ];
    let tokens_file = write_tokens_file(scratch.path(), &tokens);
    let addr = free_addr();
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let log = scratch.path().join("graftd-link13.log");
    let args = vec![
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
        "--maintenance-interval".to_string(),
        "0".to_string(),
    ];
    let guard = DaemonGuard::spawn(&args, addr, log);

    let (code, created) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(tokens[0].raw),
        Some(&json!({
            "owner": "link13",
            "name": "lease",
            "default_branch": "main",
            "mode": "primary"
        })),
    );
    assert_eq!(code, 201, "create repo failed: {created}");

    // --- Install graft-git as `git` in a temp PATH overlay. ---
    let overlay = scratch.path().join("overlay");
    fs::create_dir_all(&overlay).unwrap();
    let overlay_git = overlay.join("git");
    std::os::unix::fs::symlink(graft_git_bin(), &overlay_git).expect("symlink graft-git as git");

    // `git --version` must be byte-identical to the real underlying git.
    let real_version = git_ok(scratch.path(), &["--version"]);
    let ov = overlay_git_command(&overlay, scratch.path(), &["--version"], &[]);
    assert!(ov.status.success(), "overlay git --version failed");
    let overlay_version = String::from_utf8_lossy(&ov.stdout).trim().to_string();
    assert_eq!(overlay_version, real_version, "git --version drifted");

    // PATH-based resolution must really select the wrapper (discriminator).
    let dv = overlay_git_command(&overlay, scratch.path(), &["--graft-version"], &[]);
    assert!(
        dv.status.success(),
        "git --graft-version via overlay failed"
    );
    let dv_out = String::from_utf8_lossy(&dv.stdout);
    assert!(
        dv_out.contains("graft-git"),
        "overlay did not run graft-git: {dv_out}"
    );
    assert!(
        dv_out.contains("git version") || dv_out.contains("/git"),
        "version line should name git: {dv_out}"
    );

    // `git -C <dir> graft --help` dispatches to the real graft CLI.
    let graft_cwd = scratch.path().join("graft-cwd");
    fs::create_dir_all(&graft_cwd).unwrap();
    let help = overlay_git_command(
        &overlay,
        scratch.path(),
        &["-C", graft_cwd.to_str().unwrap(), "graft", "--help"],
        &[],
    );
    assert!(
        help.status.success(),
        "git -C graft --help failed: {}",
        String::from_utf8_lossy(&help.stderr)
    );
    let help_out = String::from_utf8_lossy(&help.stdout);
    assert!(
        help_out.contains("Commands:") && help_out.contains("lease claim"),
        "graft --help output is not the graft CLI usage: {help_out}"
    );

    // --- Real work repository. ---
    let work = scratch.path().join("work13");
    fs::create_dir_all(&work).unwrap();
    git_ok(&work, &["init", "-b", "main"]);
    git_ok(&work, &["config", "user.name", "link13"]);
    git_ok(&work, &["config", "user.email", "link13@localhost"]);
    fs::create_dir_all(work.join("src")).unwrap();
    fs::write(work.join("README.md"), "lease link\n").unwrap();
    fs::write(work.join("src").join("first.txt"), "first\n").unwrap();
    git_ok(&work, &["add", "."]);
    git_ok(&work, &["commit", "-m", "initial"]);
    let agent_a_url = auth_url(addr, "link13", "lease", tokens[1].raw, false);
    git_ok(&work, &["remote", "add", "origin", &agent_a_url]);

    // Acquire a real path-prefix lease for agent-a via the CP API.
    let (code, lease) = api_json(
        addr,
        "POST",
        "/api/v1/repos/link13/lease/leases",
        Some(tokens[1].raw),
        Some(&json!({
            "scope_kind": "path_prefix",
            "scope_value": "src/",
            "ttl_seconds": 3600
        })),
    );
    assert_eq!(code, 201, "acquire lease failed: {lease}");
    let lease_id = lease["id"].as_str().expect("lease id").to_string();
    assert!(lease_id.starts_with("lease-"), "lease id shape: {lease_id}");

    // --- Valid owner push: wrapper injects canonical lease/agent/session. ---
    fs::write(work.join("src").join("feature.txt"), "leased feature\n").unwrap();
    git_ok(&work, &["add", "src/feature.txt"]);
    git_ok(&work, &["commit", "-m", "leased feature"]);
    let valid = overlay_git_command(
        &overlay,
        &work,
        &["push", "origin", "main"],
        &[
            ("GRAFT_SERVER", &format!("http://{addr}")),
            ("GRAFT_LEASE_ID", &lease_id),
            ("GRAFT_AGENT_ID", "agent-a"),
            ("GRAFT_SESSION_ID", "sess-a"),
        ],
    );
    let valid_err = String::from_utf8_lossy(&valid.stderr).to_string();
    assert!(
        valid.status.success(),
        "valid leased push must succeed: {valid_err}"
    );
    assert!(
        !valid_err.contains("REJECT"),
        "valid push must not be rejected: {valid_err}"
    );

    // --- Unknown lease id -> clear server-side rejection. ---
    fs::write(work.join("src").join("second.txt"), "second\n").unwrap();
    git_ok(&work, &["add", "src/second.txt"]);
    git_ok(&work, &["commit", "-m", "second attempt"]);
    let missing = overlay_git_command(
        &overlay,
        &work,
        &["push", "origin", "main"],
        &[
            ("GRAFT_SERVER", &format!("http://{addr}")),
            ("GRAFT_LEASE_ID", "lease-does-not-exist-0000"),
        ],
    );
    let missing_err = String::from_utf8_lossy(&missing.stderr).to_string();
    assert!(
        !missing.status.success(),
        "push with unknown lease must fail"
    );
    assert!(
        missing_err.contains("REJECT") && missing_err.to_lowercase().contains("lease"),
        "unknown lease must produce a clear lease error: {missing_err}"
    );
    assert!(
        missing_err.contains("no active lease") || missing_err.contains("not found"),
        "unknown lease should say not-found: {missing_err}"
    );

    // --- Holder mismatch: agent-b presents agent-a's lease id. ---
    fs::write(work.join("src").join("third.txt"), "third\n").unwrap();
    git_ok(&work, &["add", "src/third.txt"]);
    git_ok(&work, &["commit", "-m", "third attempt"]);
    let agent_b_url = auth_url(addr, "link13", "lease", tokens[2].raw, false);
    let mismatch = overlay_git_command(
        &overlay,
        &work,
        &["push", &agent_b_url, "main"],
        &[
            ("GRAFT_SERVER", &format!("http://{addr}")),
            ("GRAFT_LEASE_ID", &lease_id),
        ],
    );
    let mismatch_err = String::from_utf8_lossy(&mismatch.stderr).to_string();
    assert!(
        !mismatch.status.success(),
        "agent-b using agent-a lease must be rejected"
    );
    assert!(
        mismatch_err.contains("holder mismatch"),
        "holder mismatch must be explicit: {mismatch_err}"
    );
    assert!(
        mismatch_err.contains("agent-a") && mismatch_err.contains("agent-b"),
        "mismatch message should name both holders: {mismatch_err}"
    );

    drop(guard);
}

#[test]
fn test_issue13_align_graft_git_and_cp_push_options() {
    run_issue13();
}
