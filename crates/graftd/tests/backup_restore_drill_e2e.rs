//! Real-binary V2 E2E for CAP-15: `graftd backup` + `graftd restore-drill`.
//! Covers live-home backup, CP/WAL replay parity, full git bundle ref parity,
//! secret exclusion, live-home ancestor verification after new commits, and
//! fail-closed exit 1 on corrupted git bundles, CP state files, and extra files.

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn real_git() -> PathBuf {
    if let Ok(p) = std::env::var("GRAFT_REAL_GIT") {
        return PathBuf::from(p);
    }
    let pinned = Path::new("/data00/spawn-toolchain/opt/git-2.52.0/bin/git");
    if pinned.is_file() {
        return pinned.to_path_buf();
    }
    PathBuf::from("git")
}

fn free_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral")
        .local_addr()
        .expect("addr")
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir =
            std::env::temp_dir().join(format!("graft-cap15-e2e-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("scratch dir");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DaemonGuard(Child);

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
) -> Result<(u16, Value), String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req_head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("bad http response")?;
    let status = String::from_utf8_lossy(&buf[..split])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let value = serde_json::from_slice(&buf[split + 4..])
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&buf[split + 4..])}));
    Ok((status, value))
}

fn api_json(addr: SocketAddr, method: &str, path: &str, token: &str, body: &Value) -> (u16, Value) {
    http_call(
        addr,
        method,
        path,
        Some(token),
        &serde_json::to_vec(body).expect("json"),
    )
    .expect("http call")
}

fn git_cmd(args: &[&str], cwd: Option<&Path>) -> Output {
    let mut cmd = Command::new(real_git());
    cmd.args(args)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY");
    if let Some(d) = cwd {
        cmd.current_dir(d);
    }
    cmd.output().expect("run git")
}

fn git_ok(args: &[&str], cwd: Option<&Path>) -> String {
    let out = git_cmd(args, cwd);
    assert!(
        out.status.success(),
        "git {args:?} failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn sha256_hex(raw: &str) -> String {
    Sha256::digest(raw.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn write_token_file(path: &Path, admin: &str, writer: &str, maintainer: &str) {
    let record = |id: &str, raw: &str, login: &str, role: &str| {
        json!({
            "id": id,
            "token_sha256": sha256_hex(raw),
            "principal": {"kind": "human", "login": login, "role": role},
            "role": role,
            "repos": [],
            "status": "active",
            "created_at": "2026-01-01T00:00:00Z",
        })
    };
    let tokens = json!([
        record("tok-admin", admin, "cap15-admin", "admin"),
        record("tok-writer", writer, "cap15-writer", "write"),
        record("tok-maint", maintainer, "cap15-maint", "maintainer"),
    ]);
    fs::create_dir_all(path.parent().expect("token parent")).unwrap();
    fs::write(path, serde_json::to_vec_pretty(&tokens).unwrap()).unwrap();
}

fn spawn_home_daemon(home: &Path, addr: SocketAddr, log: &Path) -> DaemonGuard {
    spawn_home_daemon_with_env(home, addr, log, &[])
}

fn spawn_home_daemon_with_env(
    home: &Path,
    addr: SocketAddr,
    log: &Path,
    envs: &[(&str, &str)],
) -> DaemonGuard {
    let log_file = fs::File::create(log).expect("log file");
    let mut cmd = Command::new(graftd_bin());
    cmd.args([
        "--home",
        home.to_str().unwrap(),
        "--listen",
        &addr.to_string(),
        "--maintenance-interval",
        "0",
        "--shadow-interval",
        "0",
    ])
    .env_remove("GRAFT_AUTH_MODE")
    .env_remove("GRAFT_ADMIN_TOKEN")
    .stdout(Stdio::from(log_file.try_clone().unwrap()))
    .stderr(Stdio::from(log_file));
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let child = cmd.spawn().expect("spawn graftd");
    let guard = DaemonGuard(child);
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if matches!(http_call(addr, "GET", "/healthz", None, &[]), Ok((200, _))) {
            return guard;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let logs = fs::read_to_string(log).unwrap_or_default();
    panic!("graftd on {addr} did not become healthy:\n{logs}");
}

fn run_graftd_cli(args: &[&str]) -> Output {
    Command::new(graftd_bin())
        .args(args)
        .env_remove("GRAFT_HOME")
        .output()
        .expect("run graftd cli")
}

fn all_files(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(entries) = fs::read_dir(root) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(all_files(&p));
            } else if p.is_file() {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

fn copy_dir_all(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for e in fs::read_dir(src).unwrap().flatten() {
        let target = dst.join(e.file_name());
        if e.path().is_dir() {
            copy_dir_all(&e.path(), &target);
        } else {
            fs::copy(e.path(), &target).unwrap();
        }
    }
}

fn flip_byte(path: &Path, offset_from_end: u64) {
    let len = fs::metadata(path).unwrap().len();
    let pos = len.saturating_sub(offset_from_end.max(1));
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    f.seek(SeekFrom::Start(pos)).unwrap();
    let mut b = [0u8; 1];
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0x5a;
    f.seek(SeekFrom::Start(pos)).unwrap();
    f.write_all(&b).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn backup_and_verified_restore_drill_v2_e2e() {
    let scratch = Scratch::new();
    let home = scratch.0.join("home");
    let config_dir = home.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let admin_tok = "cap15-admin-secret-token-001";
    let writer_tok = "cap15-writer-secret-token-02";
    let maint_tok = "cap15-maint-secret-token-003";
    write_token_file(
        &config_dir.join("tokens.json"),
        admin_tok,
        writer_tok,
        maint_tok,
    );
    fs::write(config_dir.join("admin.token"), format!("{admin_tok}\n")).unwrap();
    fs::write(
        config_dir.join("watchdog-webhook.url"),
        "https://secret.example/hook\n",
    )
    .unwrap();

    let addr = free_addr();
    let _guard = spawn_home_daemon(&home, addr, &scratch.0.join("graftd.log"));
    let data = home.join("data");
    fs::create_dir_all(data.join("dp-artifacts/decoy")).unwrap();
    fs::write(data.join("admin.token"), b"data-decoy-admin\n").unwrap();
    fs::write(
        data.join("dp-artifacts/decoy/watchdog-webhook.url"),
        b"https://decoy\n",
    )
    .unwrap();
    fs::write(
        data.join("dp-artifacts/decoy/private.key"),
        b"PRIVATE KEY\n",
    )
    .unwrap();
    fs::write(
        data.join("dp-artifacts/blob-1.bin"),
        b"artifact-payload-v1\n",
    )
    .unwrap();

    for name in ["alpha", "beta"] {
        let (code, v) = api_json(
            addr,
            "POST",
            "/api/v1/repos",
            admin_tok,
            &json!({"owner": "cap15", "name": name, "default_branch": "main", "mode": "primary"}),
        );
        assert_eq!(code, 201, "create repo {name}: {v}");
    }

    for name in ["alpha", "beta"] {
        let work = scratch.0.join(format!("work-{name}"));
        fs::create_dir_all(&work).unwrap();
        git_ok(&["init", "-q", "-b", "main"], Some(&work));
        git_ok(&["config", "user.email", "cap15@example.test"], Some(&work));
        git_ok(&["config", "user.name", "CAP15"], Some(&work));
        fs::write(work.join("README.md"), format!("{name} base\n")).unwrap();
        git_ok(&["add", "."], Some(&work));
        git_ok(&["commit", "-qm", "base"], Some(&work));
        let base_oid = git_ok(&["rev-parse", "HEAD"], Some(&work));
        let url = format!(
            "http://{writer_tok}@127.0.0.1:{}/cap15/{name}.git",
            addr.port()
        );
        git_ok(&["push", "-q", &url, "main:main"], Some(&work));

        if name == "alpha" {
            fs::write(work.join("feature.txt"), "alpha change body\n").unwrap();
            git_ok(&["add", "."], Some(&work));
            git_ok(&["commit", "-qm", "feature"], Some(&work));
            let feature_alpha = git_ok(&["rev-parse", "HEAD"], Some(&work));
            let push_for = git_cmd(&["push", &url, "HEAD:refs/for/main"], Some(&work));
            assert!(
                !String::from_utf8_lossy(&push_for.stderr).contains("REJECT"),
                "refs/for push: {:?}",
                push_for
            );

            let lease = api_json(
                addr,
                "POST",
                "/api/v1/repos/cap15/alpha/leases",
                writer_tok,
                &json!({"scope_kind": "path_prefix", "scope_value": "feature.txt", "ttl_seconds": 3600}),
            );
            assert_eq!(lease.0, 201, "claim lease: {:?}", lease.1);
            let att = api_json(
                addr,
                "POST",
                "/api/v1/repos/cap15/alpha/attestations",
                maint_tok,
                &json!({
                    "check_id": "cap15-drill-smoke",
                    "verdict": "pass",
                    "base_oid": base_oid,
                    "head_oid": feature_alpha,
                    "policy_hash": "",
                }),
            );
            assert_eq!(att.0, 201, "record attestation: {:?}", att.1);
        }
    }

    // Ensure refs/for/main materialized a Change record in CP state.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (code, changes) = http_call(
            addr,
            "GET",
            "/api/v1/repos/cap15/alpha/changes",
            Some(admin_tok),
            &[],
        )
        .unwrap_or((0, Value::Null));
        if code == 200 && changes.to_string().contains("head_oid") {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "change for refs/for/main not visible: {changes}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }

    let bundle = scratch.0.join("bundle");
    let out = run_graftd_cli(&[
        "backup",
        "--home",
        home.to_str().unwrap(),
        "--out",
        bundle.to_str().unwrap(),
        "--json",
    ]);
    assert!(
        out.status.success(),
        "backup failed: {}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
    let bj: Value = serde_json::from_slice(&out.stdout).expect("backup json");
    assert_eq!(bj["ok"], true);

    let manifest: Value =
        serde_json::from_slice(&fs::read(bundle.join("backup-manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schema_version"], 1);
    assert_eq!(manifest["counts"]["repos"], 2);
    assert!(
        manifest["counts"]["changes"].as_u64().unwrap() >= 1,
        "expected >=1 change: {manifest}"
    );
    assert!(
        manifest["counts"]["leases"].as_u64().unwrap() >= 1,
        "expected >=1 lease"
    );
    assert!(
        manifest["counts"]["attestations"].as_u64().unwrap() >= 1,
        "expected >=1 attestation"
    );
    assert_eq!(manifest["repos"].as_array().unwrap().len(), 2);

    for f in all_files(&bundle) {
        let name = f.file_name().unwrap().to_str().unwrap();
        assert!(
            !matches!(name, "admin.token" | "tokens.json" | "watchdog-webhook.url")
                && !name.ends_with(".key"),
            "secret file leaked into bundle: {}",
            f.display()
        );
    }

    let run_drill = |dir: &Path, live: Option<&Path>| {
        let mut args = vec!["restore-drill", "--bundle", dir.to_str().unwrap(), "--json"];
        if let Some(l) = live {
            args.push("--verify-against-home");
            args.push(l.to_str().unwrap());
        }
        run_graftd_cli(&args)
    };

    // 1) Initial verified drill against live home: exact parity.
    let d1 = run_drill(&bundle, Some(&home));
    assert_eq!(
        d1.status.code(),
        Some(0),
        "drill1: {}\n{}",
        String::from_utf8_lossy(&d1.stderr),
        String::from_utf8_lossy(&d1.stdout)
    );
    let d1j: Value = serde_json::from_slice(&d1.stdout).unwrap();
    assert_eq!(d1j["ok"], true);
    assert_eq!(d1j["counts"], manifest["counts"]);
    assert!(d1j["refs_verified"].as_u64().unwrap() > 0);
    assert!(d1j["repos_verified"].as_u64().unwrap() == 2);

    // 2) Advance live alpha main by 1 commit -> backed refs are ancestors -> exit 0.
    let work_alpha = scratch.0.join("work-alpha");
    fs::write(work_alpha.join("advance.txt"), "second wave commit\n").unwrap();
    git_ok(&["add", "."], Some(&work_alpha));
    git_ok(&["commit", "-qm", "advance main"], Some(&work_alpha));
    let url_a = format!(
        "http://{writer_tok}@127.0.0.1:{}/cap15/alpha.git",
        addr.port()
    );
    git_ok(&["push", "-q", &url_a, "main:main"], Some(&work_alpha));
    let d2 = run_drill(&bundle, Some(&home));
    assert_eq!(
        d2.status.code(),
        Some(0),
        "drill2 ancestor: {}\n{}",
        String::from_utf8_lossy(&d2.stderr),
        String::from_utf8_lossy(&d2.stdout)
    );
    let d2j: Value = serde_json::from_slice(&d2.stdout).unwrap();
    assert!(
        d2j["ancestor_checks"].as_u64().unwrap() >= 1,
        "expected ancestor path exercised: {d2j}"
    );

    // 3) Corrupt 1 byte in a repo .bundle -> exit 1 + clear diagnostic.
    let corrupt_git = scratch.0.join("corrupt-git");
    copy_dir_all(&bundle, &corrupt_git);
    let bundle_file = all_files(&corrupt_git)
        .into_iter()
        .find(|p| p.extension().map(|e| e == "bundle").unwrap_or(false))
        .expect("repo .bundle in bundle dir");
    flip_byte(&bundle_file, 12);
    let cg = run_drill(&corrupt_git, Some(&home));
    assert_eq!(cg.status.code(), Some(1), "corrupt bundle must exit 1");
    assert!(
        String::from_utf8_lossy(&cg.stderr).contains("checksum mismatch"),
        "stderr: {}",
        String::from_utf8_lossy(&cg.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&cg.stdout).unwrap()["ok"],
        false
    );

    // 4) Corrupt 1 byte in a CP state snapshot in a separate copy -> exit 1.
    let corrupt_cp = scratch.0.join("corrupt-cp");
    copy_dir_all(&bundle, &corrupt_cp);
    let state_file = all_files(&corrupt_cp)
        .into_iter()
        .find(|p| {
            p.starts_with(corrupt_cp.join("cp-state"))
                && p.extension().map(|e| e == "json").unwrap_or(false)
        })
        .expect("cp-state json file in bundle");
    flip_byte(&state_file, 2);
    let cc = run_drill(&corrupt_cp, Some(&home));
    assert_eq!(cc.status.code(), Some(1), "corrupt cp-state must exit 1");
    assert!(
        String::from_utf8_lossy(&cc.stderr).contains("checksum mismatch"),
        "stderr: {}",
        String::from_utf8_lossy(&cc.stderr)
    );

    // 5) Extra unmanifested file in bundle -> fail-closed exit 1; original bundle untouched.
    let corrupt_extra = scratch.0.join("corrupt-extra");
    copy_dir_all(&bundle, &corrupt_extra);
    fs::write(corrupt_extra.join("stray.txt"), b"unmanifested\n").unwrap();
    assert_eq!(run_drill(&corrupt_extra, None).status.code(), Some(1));
    assert_eq!(run_drill(&bundle, None).status.code(), Some(0));
}

#[test]
fn backup_repo_filter_and_empty_repo_e2e() {
    let scratch = Scratch::new();
    let home = scratch.0.join("home");
    let config_dir = home.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let admin_tok = "cap15-filter-admin-token-1";
    let writer_tok = "cap15-filter-writer-token2";
    write_token_file(
        &config_dir.join("tokens.json"),
        admin_tok,
        writer_tok,
        admin_tok,
    );

    let addr = free_addr();
    let _guard = spawn_home_daemon(&home, addr, &scratch.0.join("graftd.log"));
    for name in ["emptyrepo", "fullrepo"] {
        let (code, v) = api_json(
            addr,
            "POST",
            "/api/v1/repos",
            admin_tok,
            &json!({"owner": "cap15", "name": name, "default_branch": "main", "mode": "primary"}),
        );
        assert_eq!(code, 201, "create {name}: {v}");
    }
    let work = scratch.0.join("work-full");
    fs::create_dir_all(&work).unwrap();
    git_ok(&["init", "-q", "-b", "main"], Some(&work));
    git_ok(&["config", "user.email", "cap15@example.test"], Some(&work));
    git_ok(&["config", "user.name", "CAP15"], Some(&work));
    fs::write(work.join("a.txt"), "full\n").unwrap();
    git_ok(&["add", "."], Some(&work));
    git_ok(&["commit", "-qm", "base"], Some(&work));
    let url = format!(
        "http://{writer_tok}@127.0.0.1:{}/cap15/fullrepo.git",
        addr.port()
    );
    git_ok(&["push", "-q", &url, "main:main"], Some(&work));

    let out = scratch.0.join("bundle-filter");
    let b = run_graftd_cli(&[
        "backup",
        "--home",
        home.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--repos",
        "cap15/emptyrepo",
    ]);
    assert!(b.status.success(), "filtered backup: {:?}", b);
    assert!(String::from_utf8_lossy(&b.stdout).contains("backup ok"));

    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("backup-manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["counts"]["repos"], 2);
    let repos = manifest["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["full_name"], "cap15/emptyrepo");
    assert!(repos[0]["bundle_path"].is_null());
    assert!(repos[0]["refs"].as_object().unwrap().is_empty());

    let d = run_graftd_cli(&["restore-drill", "--bundle", out.to_str().unwrap()]);
    assert_eq!(d.status.code(), Some(0), "empty repo drill: {:?}", d);

    let unknown = scratch.0.join("bundle-unknown");
    let bad = run_graftd_cli(&[
        "backup",
        "--home",
        home.to_str().unwrap(),
        "--out",
        unknown.to_str().unwrap(),
        "--repos",
        "cap15/does-not-exist",
        "--json",
    ]);
    assert_eq!(
        bad.status.code(),
        Some(1),
        "unknown --repos must fail closed"
    );
}

#[test]
fn backup_and_restore_drill_shallow_bare_repo_e2e() {
    let scratch = Scratch::new();
    let home = scratch.0.join("home");
    let data = home.join("data");
    fs::create_dir_all(data.join("cp-state")).unwrap();

    // Create a 2-commit upstream repo, then shallow-clone (--depth=1) into the
    // live Graft dp-repos bare location so `repo.git/shallow` exists with a
    // genuinely truncated parent OID.
    let upstream = scratch.0.join("upstream");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(&["init", "-q", "-b", "main"], Some(&upstream));
    git_ok(
        &["config", "user.email", "cap15@example.com"],
        Some(&upstream),
    );
    git_ok(&["config", "user.name", "CAP15"], Some(&upstream));
    fs::write(upstream.join("file.txt"), "v1\n").unwrap();
    git_ok(&["add", "."], Some(&upstream));
    git_ok(&["commit", "-qm", "c1"], Some(&upstream));
    fs::write(upstream.join("file.txt"), "v2\n").unwrap();
    git_ok(&["add", "."], Some(&upstream));
    git_ok(&["commit", "-qm", "c2"], Some(&upstream));

    let live_bare = data.join("dp-repos/cap15/shallowrepo/repo.git");
    fs::create_dir_all(live_bare.parent().unwrap()).unwrap();
    let up_url = format!("file://{}", upstream.display());
    git_ok(
        &[
            "clone",
            "-q",
            "--bare",
            "--depth=1",
            &up_url,
            live_bare.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        live_bare.join("shallow").is_file(),
        "fixture bare repo must be shallow"
    );

    let out = scratch.0.join("bundle-shallow");
    let b = run_graftd_cli(&[
        "backup",
        "--home",
        home.to_str().unwrap(),
        "--out",
        out.to_str().unwrap(),
        "--json",
    ]);
    assert!(b.status.success(), "shallow backup failed: {:?}", b);
    let manifest: Value =
        serde_json::from_slice(&fs::read(out.join("backup-manifest.json")).unwrap()).unwrap();
    assert!(
        manifest["files"]["dp-repos/cap15/shallowrepo/shallow"].is_string(),
        "manifest must archive and checksum shallow boundary"
    );

    let d = run_graftd_cli(&[
        "restore-drill",
        "--bundle",
        out.to_str().unwrap(),
        "--verify-against-home",
        home.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(d.status.code(), Some(0), "shallow restore-drill: {:?}", d);
    let dj: Value = serde_json::from_slice(&d.stdout).unwrap();
    assert_eq!(dj["ok"], true);
    assert_eq!(dj["repos_verified"], 1);
}

fn http_call_raw(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content_type: &str,
    token: &str,
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(5)).map_err(|e| e.to_string())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: {content_type}\r\nAuthorization: Bearer {token}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req_head.as_bytes())
        .and_then(|()| stream.write_all(body))
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("bad http response")?;
    let status = String::from_utf8_lossy(&buf[..split])
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, buf[split + 4..].to_vec()))
}

fn init_commit_repo(dir: &Path, file: &str, content: &str, msg: &str) -> String {
    fs::create_dir_all(dir).unwrap();
    git_ok(&["init", "-q", "-b", "main"], Some(dir));
    git_ok(&["config", "user.email", "cap15@example.test"], Some(dir));
    git_ok(&["config", "user.name", "CAP15"], Some(dir));
    fs::write(dir.join(file), content).unwrap();
    git_ok(&["add", "."], Some(dir));
    git_ok(&["commit", "-qm", msg], Some(dir));
    git_ok(&["rev-parse", "HEAD"], Some(dir))
}

fn assert_no_secret_files(root: &Path) {
    for f in all_files(root) {
        let name = f.file_name().unwrap().to_str().unwrap();
        let lower = name.to_ascii_lowercase();
        assert!(
            !matches!(
                lower.as_str(),
                "admin.token" | "tokens.json" | "watchdog-webhook.url" | ".env"
            ) && !lower.ends_with(".key")
                && !lower.ends_with(".pem")
                && !lower.ends_with(".env")
                && !lower.starts_with(".env."),
            "secret file leaked into {}: {}",
            root.display(),
            f.display()
        );
    }
}

#[test]
fn test_backup_restore_live_daemon_boot_and_retention() {
    let scratch = Scratch::new();
    let h1_home = scratch.0.join("h1_home");
    let h1_cfg = h1_home.join("config");
    fs::create_dir_all(&h1_cfg).unwrap();
    let admin_tok = "cap15-dr-admin-secret-0001";
    let writer_tok = "cap15-dr-writer-secret-002";
    let maint_tok = "cap15-dr-maint-secret-0003";
    write_token_file(
        &h1_cfg.join("tokens.json"),
        admin_tok,
        writer_tok,
        maint_tok,
    );

    let addr1 = free_addr();
    let guard1 = spawn_home_daemon(&h1_home, addr1, &scratch.0.join("graftd1.log"));
    let h1_data = h1_home.join("data");
    for (name, body) in [
        ("admin.token", b"decoy-admin\n".as_slice()),
        ("tls.pem", b"DECOY PEM\n".as_slice()),
        ("service.env", b"SECRET=1\n".as_slice()),
        ("private.key", b"DECOY KEY\n".as_slice()),
    ] {
        fs::write(h1_data.join(name), body).unwrap();
    }

    for name in ["primary", "shallow"] {
        let (code, v) = api_json(
            addr1,
            "POST",
            "/api/v1/repos",
            admin_tok,
            &json!({"owner": "cap15", "name": name, "default_branch": "main", "mode": "primary"}),
        );
        assert_eq!(code, 201, "create {name}: {v}");
    }

    // Seed primary repo: main commit, ref creation (persisting epoch.meta),
    // open change via refs/for/main, lease, attestation, and CAS artifact.
    let work = scratch.0.join("work-primary");
    let base_oid = init_commit_repo(&work, "README.md", "dr base\n", "base");
    let url1 = format!(
        "http://{writer_tok}@127.0.0.1:{}/cap15/primary.git",
        addr1.port()
    );
    git_ok(&["push", "-q", &url1, "main:main"], Some(&work));

    let (ref_code, ref_val) = api_json(
        addr1,
        "POST",
        "/api/v1/repos/cap15/primary/git/refs",
        maint_tok,
        &json!({"ref": "refs/heads/release-v1", "sha": base_oid}),
    );
    assert_eq!(ref_code, 201, "create release-v1 ref: {ref_val}");
    let epoch_before = ref_val["fencing_epoch"].as_u64().expect("fencing_epoch");
    assert!(epoch_before >= 2, "expected epoch >= 2, got {ref_val}");

    let h1_epoch_path = h1_data.join("dp-repos/cap15/primary/epoch.meta");
    assert!(h1_epoch_path.is_file(), "epoch.meta must exist on h1");

    fs::write(work.join("feature.txt"), "dr feature\n").unwrap();
    git_ok(&["add", "."], Some(&work));
    git_ok(&["commit", "-qm", "feature"], Some(&work));
    let feature_oid = git_ok(&["rev-parse", "HEAD"], Some(&work));
    let push_for = git_cmd(&["push", &url1, "HEAD:refs/for/main"], Some(&work));
    assert!(
        !String::from_utf8_lossy(&push_for.stderr).contains("REJECT"),
        "refs/for push failed: {push_for:?}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let (code, changes) = http_call(
            addr1,
            "GET",
            "/api/v1/repos/cap15/primary/changes",
            Some(admin_tok),
            &[],
        )
        .unwrap_or((0, Value::Null));
        if code == 200 && changes.to_string().contains("head_oid") {
            break;
        }
        assert!(Instant::now() < deadline, "change not visible: {changes}");
        std::thread::sleep(Duration::from_millis(50));
    }

    let (lease_code, lease_val) = api_json(
        addr1,
        "POST",
        "/api/v1/repos/cap15/primary/leases",
        writer_tok,
        &json!({"scope_kind": "path_prefix", "scope_value": "feature.txt", "ttl_seconds": 3600}),
    );
    assert_eq!(lease_code, 201, "claim lease: {lease_val}");

    let (att_code, att_val) = api_json(
        addr1,
        "POST",
        "/api/v1/repos/cap15/primary/attestations",
        maint_tok,
        &json!({
            "check_id": "cap15-dr-check",
            "verdict": "pass",
            "base_oid": base_oid,
            "head_oid": feature_oid,
            "policy_hash": "",
        }),
    );
    assert_eq!(att_code, 201, "record attestation: {att_val}");

    let artifact_bytes = b"cap15-dr-cas-artifact-payload\n";
    let (art_code, art_raw) = http_call_raw(
        addr1,
        "POST",
        "/api/v1/repos/cap15/primary/artifacts?name=build.log",
        "application/octet-stream",
        writer_tok,
        artifact_bytes,
    )
    .expect("upload artifact");
    assert_eq!(
        art_code,
        201,
        "upload artifact: {}",
        String::from_utf8_lossy(&art_raw)
    );
    let art_meta: Value = serde_json::from_slice(&art_raw).expect("artifact json");
    let artifact_digest = art_meta["digest"].as_str().expect("digest").to_string();

    // Seed shallow bare repo with a genuine truncated parent boundary.
    let upstream = scratch.0.join("shallow-upstream");
    init_commit_repo(&upstream, "s.txt", "v1\n", "c1");
    fs::write(upstream.join("s.txt"), "v2\n").unwrap();
    git_ok(&["add", "."], Some(&upstream));
    git_ok(&["commit", "-qm", "c2"], Some(&upstream));
    let shallow_bare = h1_data.join("dp-repos/cap15/shallow/repo.git");
    let up_url = format!("file://{}", upstream.display());
    git_ok(
        &[
            "--git-dir",
            shallow_bare.to_str().unwrap(),
            "fetch",
            "--depth=1",
            &up_url,
            "refs/heads/main:refs/heads/main",
        ],
        None,
    );
    let h1_shallow_path = shallow_bare.join("shallow");
    assert!(h1_shallow_path.is_file(), "shallow boundary must exist");
    let h1_shallow = fs::read(&h1_shallow_path).unwrap();
    assert!(!h1_shallow.is_empty());

    // Capture baseline API state from graftd #1.
    let snap_api = |addr: SocketAddr| -> Vec<Value> {
        [
            "/api/v1/repos",
            "/api/v1/repos/cap15/primary/changes",
            "/api/v1/repos/cap15/primary/leases",
            "/api/v1/repos/cap15/primary/attestations",
            "/api/v1/repos/cap15/primary/artifacts",
        ]
        .into_iter()
        .map(|p| {
            let (code, v) = http_call(addr, "GET", p, Some(admin_tok), &[]).expect("GET api");
            assert_eq!(code, 200, "GET {p} -> {v}");
            v
        })
        .collect()
    };
    let h1_epoch_meta = fs::read(&h1_epoch_path).unwrap();
    let h1_epoch_json: Value = serde_json::from_slice(&h1_epoch_meta).unwrap();
    let h1_epoch_final = h1_epoch_json["epoch"].as_u64().expect("h1 epoch");
    assert!(
        h1_epoch_final >= epoch_before,
        "epoch must not regress during seeding: initial={epoch_before} final={h1_epoch_final}"
    );
    let baseline = snap_api(addr1);
    let (dl_code, dl_bytes) = http_call_raw(
        addr1,
        "GET",
        &format!("/api/v1/repos/cap15/primary/artifacts/{artifact_digest}"),
        "application/octet-stream",
        admin_tok,
        &[],
    )
    .expect("download artifact");
    assert_eq!(dl_code, 200);
    assert_eq!(dl_bytes, artifact_bytes);

    // Rolling retention (--keep 2) leaving unrelated dirs and invalid manifests alone.
    let backups = scratch.0.join("backups");
    let unrelated = backups.join("unrelated-dir");
    let bad_manifest = backups.join("not-a-manifest");
    fs::create_dir_all(&unrelated).unwrap();
    fs::write(unrelated.join("keep-me.txt"), b"stay").unwrap();
    fs::create_dir_all(&bad_manifest).unwrap();
    fs::write(bad_manifest.join("backup-manifest.json"), b"{}").unwrap();

    let run_snap = |name: &str, keep: Option<&str>| -> (Output, Value) {
        let dir = backups.join(name);
        let mut args = vec![
            "backup",
            "--home",
            h1_home.to_str().unwrap(),
            "--out",
            dir.to_str().unwrap(),
            "--json",
        ];
        if let Some(k) = keep {
            args.extend(["--keep", k]);
        }
        let out = run_graftd_cli(&args);
        let v = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out, v)
    };
    let (b1, b1j) = run_snap("snap-1", None);
    assert!(b1.status.success(), "snap-1: {b1:?}");
    assert_eq!(b1j["ok"], true);
    assert_eq!(b1j["pruned_backups"], 0);
    std::thread::sleep(Duration::from_millis(5));

    let (b2, b2j) = run_snap("snap-2", Some("2"));
    assert!(b2.status.success(), "snap-2: {b2:?}");
    assert_eq!(b2j["ok"], true);
    assert_eq!(b2j["pruned_backups"], 0);
    assert!(backups.join("snap-1").is_dir() && backups.join("snap-2").is_dir());
    std::thread::sleep(Duration::from_millis(5));

    let (b3, b3j) = run_snap("snap-3", Some("2"));
    assert!(b3.status.success(), "snap-3: {b3:?}");
    assert_eq!(b3j["ok"], true);
    assert_eq!(b3j["pruned_backups"], 1);
    assert!(!backups.join("snap-1").exists(), "snap-1 must be pruned");
    assert!(backups.join("snap-2").is_dir());
    assert!(backups.join("snap-3").is_dir());
    assert!(unrelated.join("keep-me.txt").is_file());
    assert!(bad_manifest.join("backup-manifest.json").is_file());

    let bad_keep = run_graftd_cli(&[
        "backup",
        "--home",
        h1_home.to_str().unwrap(),
        "--out",
        backups.join("snap-bad").to_str().unwrap(),
        "--keep",
        "0",
    ]);
    assert_eq!(bad_keep.status.code(), Some(1), "--keep 0 must fail");
    assert!(backups.join("snap-2").is_dir() && backups.join("snap-3").is_dir());

    let snap3 = backups.join("snap-3");
    assert_no_secret_files(&snap3);
    let manifest: Value =
        serde_json::from_slice(&fs::read(snap3.join("backup-manifest.json")).unwrap()).unwrap();
    assert!(manifest["files"]["dp-repos/cap15/primary/epoch.meta"].is_string());
    assert!(manifest["files"]["dp-repos/cap15/shallow/shallow"].is_string());
    let art_rel = format!(
        "dp-artifacts/cap15/primary/{}/{artifact_digest}",
        &artifact_digest[..2]
    );
    assert!(
        manifest["files"][&art_rel].is_string(),
        "manifest missing CAS artifact {art_rel}: {manifest}"
    );

    // Fail-closed restore guards: tampered bundle, secret file, unknown --repos, non-empty target.
    let tampered = scratch.0.join("tampered-bundle");
    copy_dir_all(&snap3, &tampered);
    let repo_bundle = all_files(&tampered)
        .into_iter()
        .find(|p| p.extension().is_some_and(|e| e == "bundle"))
        .expect("repo bundle");
    flip_byte(&repo_bundle, 12);
    let untouched1 = scratch.0.join("untouched-1");
    let rt = run_graftd_cli(&[
        "restore",
        "--bundle",
        tampered.to_str().unwrap(),
        "--home",
        untouched1.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rt.status.code(), Some(1), "tampered restore must fail");
    assert!(String::from_utf8_lossy(&rt.stderr).contains("checksum mismatch"));
    assert_eq!(
        serde_json::from_slice::<Value>(&rt.stdout).unwrap()["ok"],
        false
    );
    assert!(!untouched1.exists());

    let secret_bundle = scratch.0.join("secret-bundle");
    copy_dir_all(&snap3, &secret_bundle);
    fs::write(secret_bundle.join("leaked.pem"), b"SECRET\n").unwrap();
    let untouched2 = scratch.0.join("untouched-2");
    let rs = run_graftd_cli(&[
        "restore",
        "--bundle",
        secret_bundle.to_str().unwrap(),
        "--home",
        untouched2.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(rs.status.code(), Some(1), "secret bundle must fail");
    assert!(!untouched2.exists());

    let untouched3 = scratch.0.join("untouched-3");
    let ru = run_graftd_cli(&[
        "restore",
        "--bundle",
        snap3.to_str().unwrap(),
        "--home",
        untouched3.to_str().unwrap(),
        "--repos",
        "cap15/missing",
        "--json",
    ]);
    assert_eq!(ru.status.code(), Some(1), "unknown --repos must fail");
    assert!(!untouched3.exists());

    let h2_home = scratch.0.join("h2_home");
    fs::create_dir_all(h2_home.join("data")).unwrap();
    fs::create_dir_all(h2_home.join("config")).unwrap();
    fs::write(h2_home.join("data/existing.txt"), b"keep-until-force").unwrap();
    fs::copy(
        h1_cfg.join("tokens.json"),
        h2_home.join("config/tokens.json"),
    )
    .unwrap();
    let r_noforce = run_graftd_cli(&[
        "restore",
        "--bundle",
        snap3.to_str().unwrap(),
        "--home",
        h2_home.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(
        r_noforce.status.code(),
        Some(1),
        "non-empty without --force must fail"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&r_noforce.stdout).unwrap()["ok"],
        false
    );
    assert!(h2_home.join("data/existing.txt").is_file());

    // Filtered restore into fresh h3_home without --force.
    let h3_home = scratch.0.join("h3_home");
    let r_filt = run_graftd_cli(&[
        "restore",
        "--bundle",
        snap3.to_str().unwrap(),
        "--home",
        h3_home.to_str().unwrap(),
        "--repos",
        "cap15/primary",
        "--json",
    ]);
    assert_eq!(
        r_filt.status.code(),
        Some(0),
        "filtered restore: {r_filt:?}"
    );
    let r_filtj: Value = serde_json::from_slice(&r_filt.stdout).unwrap();
    assert_eq!(r_filtj["ok"], true);
    assert_eq!(r_filtj["repos_restored"], 1);
    assert!(
        h3_home
            .join("data/dp-repos/cap15/primary/repo.git")
            .is_dir()
    );
    assert!(!h3_home.join("data/dp-repos/cap15/shallow").exists());

    // Full restore into h2_home with --force.
    let r_full = run_graftd_cli(&[
        "restore",
        "--bundle",
        snap3.to_str().unwrap(),
        "--home",
        h2_home.to_str().unwrap(),
        "--force",
        "--json",
    ]);
    assert_eq!(
        r_full.status.code(),
        Some(0),
        "restore --force failed: {}\n{}",
        String::from_utf8_lossy(&r_full.stderr),
        String::from_utf8_lossy(&r_full.stdout)
    );
    let r_fullj: Value = serde_json::from_slice(&r_full.stdout).unwrap();
    assert_eq!(r_fullj["ok"], true);
    assert_eq!(r_fullj["repos_restored"], 2);
    assert!(r_fullj["refs_restored"].as_u64().unwrap() >= 3);
    assert!(r_fullj["artifacts_restored"].as_u64().unwrap() >= 1);
    assert_eq!(r_fullj["counts"], manifest["counts"]);

    for sub in ["bin", "config", "logs", "tmp", "data"] {
        assert!(h2_home.join(sub).is_dir(), "missing {sub} in h2_home");
    }
    assert!(h2_home.join("config/tokens.json").is_file());
    assert!(!h2_home.join("data/existing.txt").exists());
    for entry in fs::read_dir(&h2_home).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".graft-restore-stage-"));
        assert!(!name.starts_with(".data-pre-restore-"));
    }
    assert_no_secret_files(&h2_home.join("data"));
    assert_eq!(
        fs::read(h2_home.join("data/dp-repos/cap15/primary/epoch.meta")).unwrap(),
        h1_epoch_meta
    );
    assert_eq!(
        fs::read(h2_home.join("data/dp-repos/cap15/shallow/repo.git/shallow")).unwrap(),
        h1_shallow
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&h2_home.join("data/cp-state")), 0o700);
        assert_eq!(mode(&h2_home.join("data").join(&art_rel)), 0o600);
        assert_eq!(
            mode(&h2_home.join("data/dp-repos/cap15/primary/epoch.meta")),
            0o600
        );
    }

    // Stop graftd #1 and boot real graftd #2 against restored h2_home.
    drop(guard1);
    let addr2 = free_addr();
    let _guard2 = spawn_home_daemon(&h2_home, addr2, &scratch.0.join("graftd2.log"));

    assert_eq!(snap_api(addr2), baseline);
    let (dl2_code, dl2_bytes) = http_call_raw(
        addr2,
        "GET",
        &format!("/api/v1/repos/cap15/primary/artifacts/{artifact_digest}"),
        "application/octet-stream",
        admin_tok,
        &[],
    )
    .expect("download artifact from h2");
    assert_eq!(dl2_code, 200);
    assert_eq!(dl2_bytes, artifact_bytes);

    // Clone both repos from graftd #2 and verify content.
    let clone_primary = scratch.0.join("clone-primary");
    let url2 = format!(
        "http://{writer_tok}@127.0.0.1:{}/cap15/primary.git",
        addr2.port()
    );
    git_ok(
        &["clone", "-q", &url2, clone_primary.to_str().unwrap()],
        None,
    );
    assert_eq!(
        fs::read_to_string(clone_primary.join("README.md")).unwrap(),
        "dr base\n"
    );

    let clone_shallow = scratch.0.join("clone-shallow");
    let shallow_url2 = format!(
        "http://{writer_tok}@127.0.0.1:{}/cap15/shallow.git",
        addr2.port()
    );
    git_ok(
        &[
            "clone",
            "-q",
            &shallow_url2,
            clone_shallow.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(
        fs::read_to_string(clone_shallow.join("s.txt")).unwrap(),
        "v2\n"
    );

    // Push a fresh commit and advance FencingEpoch monotonically on graftd #2.
    git_ok(
        &["config", "user.email", "cap15@example.test"],
        Some(&clone_primary),
    );
    git_ok(&["config", "user.name", "CAP15"], Some(&clone_primary));
    fs::write(clone_primary.join("after-restore.txt"), "ok\n").unwrap();
    git_ok(&["add", "."], Some(&clone_primary));
    git_ok(&["commit", "-qm", "after restore"], Some(&clone_primary));
    let after_oid = git_ok(&["rev-parse", "HEAD"], Some(&clone_primary));
    git_ok(&["push", "-q", "origin", "main:main"], Some(&clone_primary));

    let (post_code, post_val) = api_json(
        addr2,
        "POST",
        "/api/v1/repos/cap15/primary/git/refs",
        maint_tok,
        &json!({"ref": "refs/heads/post-restore", "sha": after_oid}),
    );
    assert_eq!(post_code, 201, "create post-restore ref: {post_val}");
    let epoch_after = post_val["fencing_epoch"].as_u64().expect("epoch_after");
    assert!(
        epoch_after > h1_epoch_final,
        "fencing_epoch must advance monotonically across restore: before={h1_epoch_final} after={epoch_after}"
    );
    let h2_epoch_json: Value = serde_json::from_slice(
        &fs::read(h2_home.join("data/dp-repos/cap15/primary/epoch.meta")).unwrap(),
    )
    .unwrap();
    assert_eq!(h2_epoch_json["epoch"].as_u64(), Some(epoch_after));
}

#[test]
fn test_backup_primary_only_and_pre_prune_verify_e2e() {
    let scratch = Scratch::new();
    let home = scratch.0.join("home");
    let config_dir = home.join("config");
    fs::create_dir_all(&config_dir).unwrap();
    let admin_tok = "cap15-po-admin-secret-0001";
    let writer_tok = "cap15-po-writer-secret-002";
    write_token_file(
        &config_dir.join("tokens.json"),
        admin_tok,
        writer_tok,
        admin_tok,
    );

    let addr = free_addr();
    let guard = spawn_home_daemon_with_env(
        &home,
        addr,
        &scratch.0.join("graftd.log"),
        &[("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")],
    );

    let (p_code, p_val) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        admin_tok,
        &json!({
            "owner": "cap15",
            "name": "primary-app",
            "default_branch": "main",
            "mode": "primary",
        }),
    );
    assert_eq!(p_code, 201, "create primary repo: {p_val}");
    let work = scratch.0.join("work-primary-app");
    init_commit_repo(&work, "README.md", "primary-app\n", "init primary");
    let primary_url = format!(
        "http://{writer_tok}@127.0.0.1:{}/cap15/primary-app.git",
        addr.port()
    );
    git_ok(&["push", "-q", &primary_url, "main:main"], Some(&work));

    let upstream = scratch.0.join("shadow-upstream.git");
    git_ok(
        &[
            "init",
            "-q",
            "--bare",
            "-b",
            "main",
            upstream.to_str().unwrap(),
        ],
        None,
    );
    let up_work = scratch.0.join("work-upstream");
    init_commit_repo(&up_work, "README.md", "upstream-shadow\n", "init upstream");
    git_ok(
        &["push", "-q", upstream.to_str().unwrap(), "main:main"],
        Some(&up_work),
    );
    let (s_code, s_val) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        admin_tok,
        &json!({
            "owner": "cap15",
            "name": "shadow-mirror",
            "default_branch": "main",
            "mode": "shadow_read_only",
            "upstream_url": upstream.to_str().unwrap(),
        }),
    );
    assert_eq!(s_code, 201, "create shadow repo: {s_val}");
    let (sync_code, sync_val) = api_json(
        addr,
        "POST",
        "/api/v1/repos/cap15/shadow-mirror/shadow/sync",
        writer_tok,
        &json!({"skip_github_api": true, "max_prs": 5}),
    );
    assert_eq!(sync_code, 200, "shadow sync: {sync_val}");

    let backups = scratch.0.join("backups");
    let run_po_snap = |name: &str, keep: &str| -> (Output, Value) {
        let dir = backups.join(name);
        let out = run_graftd_cli(&[
            "backup",
            "--home",
            home.to_str().unwrap(),
            "--out",
            dir.to_str().unwrap(),
            "--primary-only",
            "--verify",
            "--keep",
            keep,
            "--json",
        ]);
        let v = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
        (out, v)
    };

    // (a) Live home --primary-only --verify --keep 2 --json.
    let (b1, b1j) = run_po_snap("snap-1", "2");
    assert!(
        b1.status.success(),
        "snap-1 failed: {}\n{}",
        String::from_utf8_lossy(&b1.stderr),
        String::from_utf8_lossy(&b1.stdout)
    );
    assert_eq!(b1j["ok"], true);
    assert_eq!(b1j["repos"], 1);
    assert_eq!(b1j["skipped_shadow_repos"], 1);
    assert_eq!(b1j["verified"], true);
    assert_eq!(b1j["pruned_backups"], 0);
    assert_eq!(b1j["counts"]["repos"], 2);

    let snap1 = backups.join("snap-1");
    let manifest: Value =
        serde_json::from_slice(&fs::read(snap1.join("backup-manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["schema_version"], 1);
    assert_eq!(manifest["counts"]["repos"], 2);
    let repos = manifest["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 1);
    assert_eq!(repos[0]["full_name"], "cap15/primary-app");
    assert!(snap1.join("bundles/cap15/primary-app.bundle").is_file());
    assert!(!snap1.join("bundles/cap15/shadow-mirror.bundle").exists());
    assert!(!snap1.join("dp-repos/cap15/shadow-mirror").exists());

    let d1 = run_graftd_cli(&[
        "restore-drill",
        "--bundle",
        snap1.to_str().unwrap(),
        "--verify-against-home",
        home.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(d1.status.code(), Some(0), "drill snap-1: {d1:?}");
    let d1j: Value = serde_json::from_slice(&d1.stdout).unwrap();
    assert_eq!(d1j["ok"], true);
    assert_eq!(d1j["repos_verified"], 1);
    assert_eq!(d1j["counts"], manifest["counts"]);

    let restored_home = scratch.0.join("restored-home");
    let r1 = run_graftd_cli(&[
        "restore",
        "--bundle",
        snap1.to_str().unwrap(),
        "--home",
        restored_home.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(r1.status.code(), Some(0), "restore snap-1: {r1:?}");
    let r1j: Value = serde_json::from_slice(&r1.stdout).unwrap();
    assert_eq!(r1j["ok"], true);
    assert_eq!(r1j["repos_restored"], 1);
    assert_eq!(r1j["counts"], manifest["counts"]);

    // (b) Fail-closed mutual exclusion & mode validation.
    let bad1 = scratch.0.join("bad-1");
    let e1 = run_graftd_cli(&[
        "backup",
        "--home",
        home.to_str().unwrap(),
        "--out",
        bad1.to_str().unwrap(),
        "--primary-only",
        "--repos",
        "cap15/primary-app",
        "--json",
    ]);
    assert_ne!(e1.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&e1.stderr).contains("--primary-only"),
        "stderr: {}",
        String::from_utf8_lossy(&e1.stderr)
    );
    assert!(!bad1.exists());

    let bad2 = scratch.0.join("bad-2");
    let e2 = run_graftd_cli(&[
        "backup",
        "--home",
        home.to_str().unwrap(),
        "--out",
        bad2.to_str().unwrap(),
        "--repos",
        "cap15/primary-app",
        "--primary-only",
        "--json",
    ]);
    assert_ne!(e2.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&e2.stderr).contains("--primary-only"),
        "stderr: {}",
        String::from_utf8_lossy(&e2.stderr)
    );
    assert!(!bad2.exists());

    let bad3 = scratch.0.join("bad-3");
    assert_ne!(
        run_graftd_cli(&[
            "restore",
            "--bundle",
            snap1.to_str().unwrap(),
            "--home",
            bad3.to_str().unwrap(),
            "--primary-only",
        ])
        .status
        .code(),
        Some(0)
    );
    assert_ne!(
        run_graftd_cli(&[
            "restore-drill",
            "--bundle",
            snap1.to_str().unwrap(),
            "--verify",
        ])
        .status
        .code(),
        Some(0)
    );

    // (c) Offline zero-HTTP rolling --keep 2 --verify.
    drop(guard);
    std::thread::sleep(Duration::from_millis(5));
    let (b2, b2j) = run_po_snap("snap-2", "2");
    assert!(b2.status.success(), "snap-2 offline: {b2:?}");
    assert_eq!(b2j["verified"], true);
    assert_eq!(b2j["skipped_shadow_repos"], 1);
    assert_eq!(b2j["pruned_backups"], 0);
    assert!(backups.join("snap-1").is_dir() && backups.join("snap-2").is_dir());

    std::thread::sleep(Duration::from_millis(5));
    let (b3, b3j) = run_po_snap("snap-3", "2");
    assert!(b3.status.success(), "snap-3 offline: {b3:?}");
    assert_eq!(b3j["verified"], true);
    assert_eq!(b3j["skipped_shadow_repos"], 1);
    assert_eq!(b3j["pruned_backups"], 1);
    assert!(!backups.join("snap-1").exists(), "snap-1 must be pruned");
    assert!(backups.join("snap-2").is_dir() && backups.join("snap-3").is_dir());

    let d3 = run_graftd_cli(&[
        "restore-drill",
        "--bundle",
        backups.join("snap-3").to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(d3.status.code(), Some(0), "drill snap-3: {d3:?}");

    // (d) Zero-primary home edge case & --help check.
    let shadow_only_home = scratch.0.join("shadow-only-home");
    copy_dir_all(&home.join("data"), &shadow_only_home.join("data"));
    let _ = fs::remove_file(shadow_only_home.join("data/cp-state/cap15/primary-app.json"));
    let _ = fs::remove_file(shadow_only_home.join("data/cp-state/cap15/primary-app.changes.jsonl"));
    let _ = fs::remove_file(shadow_only_home.join("data/cp-runtime/cap15/primary-app.json"));
    let _ = fs::remove_dir_all(shadow_only_home.join("data/dp-repos/cap15/primary-app"));

    let snap_zero = scratch.0.join("snap-zero");
    let bz = run_graftd_cli(&[
        "backup",
        "--home",
        shadow_only_home.to_str().unwrap(),
        "--out",
        snap_zero.to_str().unwrap(),
        "--primary-only",
        "--verify",
        "--json",
    ]);
    assert!(bz.status.success(), "zero-primary backup: {bz:?}");
    let bzj: Value = serde_json::from_slice(&bz.stdout).unwrap();
    assert_eq!(bzj["ok"], true);
    assert_eq!(bzj["repos"], 0);
    assert_eq!(bzj["skipped_shadow_repos"], 1);
    assert_eq!(bzj["verified"], true);
    assert_eq!(bzj["counts"]["repos"], 1);

    let dz = run_graftd_cli(&[
        "restore-drill",
        "--bundle",
        snap_zero.to_str().unwrap(),
        "--json",
    ]);
    assert_eq!(dz.status.code(), Some(0), "zero-primary drill: {dz:?}");
    let dzj: Value = serde_json::from_slice(&dz.stdout).unwrap();
    assert_eq!(dzj["ok"], true);
    assert_eq!(dzj["repos_verified"], 0);

    let help = run_graftd_cli(&["--help"]);
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("--primary-only"), "help: {help_text}");
    assert!(help_text.contains("--verify"), "help: {help_text}");
}
