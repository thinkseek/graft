//! Real-binary E2E regression for Graft scale hardening (P0 + P1):
//! 1. 5,500-object initial Smart HTTP push (no 64 KiB pipe deadlock in `scan_blob_sizes`).
//! 2. 70 MiB uncompressible Smart HTTP packfile push and full clone via zero-buffer streaming, plus explicit HTTP 413 under `GRAFT_MAX_GIT_BODY`.
//! 3. Concurrent cold `/train` singleflight stampede returns 200 OK cleanly.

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

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("local_addr")
}

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new(prefix: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graftd-scale-{prefix}-{}-{}",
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

fn sha256_hex(raw: &str) -> String {
    let d = Sha256::digest(raw.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn write_admin_tokens(dir: &Path, raw_token: &str) -> PathBuf {
    let records = json!([
        {
            "id": "tok-scale-admin",
            "token_sha256": sha256_hex(raw_token),
            "principal": {"kind": "human", "login": "scale-admin", "role": "admin"},
            "role": "admin",
            "repos": [],
            "status": "active",
            "created_at": "2026-01-01T00:00:00Z",
        }
    ]);
    let path = dir.join("tokens.json");
    fs::write(&path, serde_json::to_vec_pretty(&records).unwrap()).unwrap();
    path
}

struct Daemon {
    child: Child,
}

impl Daemon {
    fn spawn(addr: SocketAddr, data: &Path, tokens: &Path, extra_env: &[(&str, &str)]) -> Self {
        let log_file = fs::File::create(data.join("graftd.log")).expect("create log");
        let mut cmd = Command::new(graftd_bin());
        cmd.args([
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data.to_str().unwrap(),
            "--auth-mode",
            "strict",
            "--tokens-file",
            tokens.to_str().unwrap(),
            "--shadow-interval",
            "0",
            "--maintenance-interval",
            "0",
        ]);
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file));
        let mut child = cmd.spawn().expect("spawn graftd");
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok(mut s) = TcpStream::connect(addr) {
                let _ = s.write_all(
                    b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                );
                let mut buf = String::new();
                if s.read_to_string(&mut buf).is_ok() && buf.starts_with("HTTP/1.1 200") {
                    return Self { child };
                }
            }
            std::thread::sleep(Duration::from_millis(30));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!("graftd failed to boot on {addr}");
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http_json(
    addr: SocketAddr,
    token: &str,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> (u16, String) {
    let mut s = TcpStream::connect(addr).expect("connect");
    let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
    let payload = body
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        payload.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    if !payload.is_empty() {
        s.write_all(&payload).unwrap();
    }
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body_str = raw
        .split_once("\r\n\r\n")
        .map_or("", |(_, b)| b)
        .to_string();
    (status, body_str)
}

fn git_cmd(cwd: &Path, args: &[&str]) -> std::process::Output {
    let mut cmd = Command::new("git");
    cmd.current_dir(cwd).args(args);
    for k in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "http_proxy",
        "https_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        cmd.env_remove(k);
    }
    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_AUTHOR_NAME", "Scale")
        .env("GIT_AUTHOR_EMAIL", "scale@local")
        .env("GIT_COMMITTER_NAME", "Scale")
        .env("GIT_COMMITTER_EMAIL", "scale@local");
    cmd.output().expect("run git")
}

fn fast_import_many_files(repo: &Path, count: usize) {
    assert!(git_cmd(repo, &["init", "-b", "main"]).status.success());
    let mut child = Command::new("git")
        .current_dir(repo)
        .args(["fast-import", "--quiet"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn fast-import");
    {
        let mut sin = child.stdin.take().unwrap();
        writeln!(sin, "commit refs/heads/main").unwrap();
        writeln!(sin, "committer Scale <scale@local> 1700000000 +0000").unwrap();
        writeln!(sin, "data 10\ninit 5500\n").unwrap();
        for i in 0..count {
            let content = format!("file-{i:05}-content\n");
            writeln!(sin, "M 100644 inline d{:02}/f{i:05}.txt", i % 50).unwrap();
            writeln!(sin, "data {}", content.len()).unwrap();
            sin.write_all(content.as_bytes()).unwrap();
            writeln!(sin).unwrap();
        }
        writeln!(sin, "done").unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert!(
        out.status.success(),
        "fast-import failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(git_cmd(repo, &["checkout", "main"]).status.success());
}

#[test]
fn test_scale_pipe_deadlock_streaming_packfile_and_train_singleflight() {
    let scratch = ScratchDir::new("p0p1");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let token = "scale-admin-token-0001";
    let tokens_path = write_admin_tokens(scratch.path(), token);
    let addr = free_addr();
    let _daemon = Daemon::spawn(addr, &data, &tokens_path, &[]);

    // 1) >=5,000 objects in a single Smart HTTP push (previously deadlocked
    //    permanently inside `scan_blob_sizes` -> `run_with_stdin`).
    let (st, _) = http_json(
        addr,
        token,
        "POST",
        "/api/v1/repos",
        Some(&json!({"owner": "scale", "name": "objs5500", "default_branch": "main"})),
    );
    assert!(st == 200 || st == 201, "create objs5500 status={st}");
    let repo5500 = scratch.path().join("repo5500");
    fs::create_dir_all(&repo5500).unwrap();
    fast_import_many_files(&repo5500, 5_500);
    let remote5500 = format!("http://admin:{token}@{addr}/scale/objs5500.git");
    let push5500 = git_cmd(&repo5500, &["push", &remote5500, "main:main"]);
    assert!(
        push5500.status.success(),
        "5,500-file push failed: {}",
        String::from_utf8_lossy(&push5500.stderr)
    );

    // 2) >64 MiB uncompressible packfile push + full clone via streaming Smart HTTP.
    let (st, _) = http_json(
        addr,
        token,
        "POST",
        "/api/v1/repos",
        Some(&json!({
            "owner": "scale",
            "name": "bigpack",
            "default_branch": "main",
            "max_scan_bytes": 128 * 1024 * 1024
        })),
    );
    assert!(st == 200 || st == 201, "create bigpack status={st}");
    let big = scratch.path().join("bigpack");
    fs::create_dir_all(&big).unwrap();
    assert!(git_cmd(&big, &["init", "-b", "main"]).status.success());
    // 35 x 2 MiB pseudo-random (uncompressible) blobs = 70 MiB packfile (> 64 MiB).
    // Deterministic LCG avoids any external RNG dependency while defeating zlib.
    let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
    let chunk_len = 2 * 1024 * 1024;
    let mut buf = vec![0u8; chunk_len];
    for idx in 0..35 {
        for word in buf.as_chunks_mut::<8>().0 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let x = state ^ (state >> 29);
            *word = x.to_le_bytes();
        }
        fs::write(big.join(format!("blob_{idx:02}.bin")), &buf).unwrap();
    }
    assert!(git_cmd(&big, &["add", "."]).status.success());
    assert!(
        git_cmd(&big, &["commit", "-m", "70MiB pack"])
            .status
            .success()
    );
    let remote_big = format!("http://admin:{token}@{addr}/scale/bigpack.git");
    let push_big = git_cmd(&big, &["push", &remote_big, "main:main"]);
    assert!(
        push_big.status.success(),
        "70 MiB streaming push failed: {}",
        String::from_utf8_lossy(&push_big.stderr)
    );
    let cloned = scratch.path().join("bigpack-clone");
    let clone_out = git_cmd(
        scratch.path(),
        &["clone", &remote_big, cloned.to_str().unwrap()],
    );
    assert!(
        clone_out.status.success(),
        "70 MiB streaming clone failed: {}",
        String::from_utf8_lossy(&clone_out.stderr)
    );
    assert!(cloned.join("blob_34.bin").is_file());

    // 3) 24-way concurrent cold `/train` singleflight stampede returns all 200 OK.
    let (st, _) = http_json(
        addr,
        token,
        "POST",
        "/api/v1/repos",
        Some(&json!({"owner": "scale", "name": "train-sf", "default_branch": "main"})),
    );
    assert!(st == 200 || st == 201);
    let tr = scratch.path().join("train-sf");
    fs::create_dir_all(&tr).unwrap();
    assert!(git_cmd(&tr, &["init", "-b", "main"]).status.success());
    fs::write(tr.join("base.txt"), "0\n").unwrap();
    assert!(git_cmd(&tr, &["add", "."]).status.success());
    assert!(git_cmd(&tr, &["commit", "-m", "base"]).status.success());
    let remote_tr = format!("http://admin:{token}@{addr}/scale/train-sf.git");
    assert!(
        git_cmd(&tr, &["push", &remote_tr, "main:main"])
            .status
            .success()
    );
    for i in 0..8 {
        assert!(
            git_cmd(&tr, &["checkout", "-B", &format!("f-{i}"), "main"])
                .status
                .success()
        );
        fs::write(tr.join(format!("f_{i}.txt")), format!("{i}\n")).unwrap();
        assert!(git_cmd(&tr, &["add", "."]).status.success());
        assert!(
            git_cmd(&tr, &["commit", "-m", &format!("c{i}")])
                .status
                .success()
        );
        assert!(
            git_cmd(&tr, &["push", &remote_tr, "HEAD:refs/for/main"])
                .status
                .success()
        );
    }
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(24));
    let mut handles = Vec::new();
    for _ in 0..24 {
        let b = std::sync::Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            let (code, body) = http_json(
                addr,
                token,
                "GET",
                "/api/v1/repos/scale/train-sf/train",
                None,
            );
            assert_eq!(code, 200, "body={body}");
            let v: Value = serde_json::from_str(&body).expect("json train");
            assert_eq!(v["clean_count"], 8);
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    // 4) Streaming Git RPC body limit (`GRAFT_MAX_GIT_BODY`) returns explicit HTTP 413.
    let addr_cap = free_addr();
    let data_cap = scratch.path().join("data-cap");
    fs::create_dir_all(&data_cap).unwrap();
    let _daemon_cap = Daemon::spawn(
        addr_cap,
        &data_cap,
        &tokens_path,
        &[("GRAFT_MAX_GIT_BODY", "1024")],
    );
    let (st, _) = http_json(
        addr_cap,
        token,
        "POST",
        "/api/v1/repos",
        Some(&json!({"owner": "scale", "name": "capped", "default_branch": "main"})),
    );
    assert!(st == 200 || st == 201);
    let mut s = TcpStream::connect(addr_cap).unwrap();
    let req = format!(
        "POST /scale/capped.git/git-receive-pack HTTP/1.1\r\n\
         Host: {addr_cap}\r\n\
         Authorization: Bearer {token}\r\n\
         Content-Length: 4096\r\n\
         Connection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    s.read_to_string(&mut raw).unwrap();
    assert!(
        raw.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected 413 under GRAFT_MAX_GIT_BODY, got: {raw}"
    );
}
