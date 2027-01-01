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
    let log_file = fs::File::create(log).expect("log file");
    let child = Command::new(graftd_bin())
        .args([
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
        .stderr(Stdio::from(log_file))
        .spawn()
        .expect("spawn graftd");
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
