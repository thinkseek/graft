//! Deterministic E2E proof for single-directory host deployment (`graftd init` + `GRAFT_HOME`).
//!
//! Verifies:
//! 1. `graftd init --home <tmp> --listen 127.0.0.1:<port>` creates `<tmp>/{data,logs,tmp,config}`,
//!    sets `config` to `0700`, writes `0600` `graftd.json`, SHA-256-only `tokens.json`,
//!    `admin.token`, and ready-to-use `spawn-graft.json` (`default_mode = "off"`, `repos = {}`),
//!    and never prints any raw token to stdout/stderr.
//! 2. Re-running `graftd init --home <tmp>` is idempotent and does not rotate existing tokens.
//! 3. Booting `GRAFT_HOME=<tmp> graftd` with zero extra flags starts in `strict` mode,
//!    rejects unauthenticated requests (`401`), accepts the generated `spawn-graft.json`
//!    token (`200`), and accepts the generated `admin.token` on `/api/v1/admin/tokens` (`200`).
//! 4. Explicit CLI flags cleanly override `graftd.json`.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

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
            "graftd-home-{prefix}-{}-{}",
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

struct DaemonGuard(Child);

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn http_get(addr: SocketAddr, path: &str, auth: Option<&str>) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n");
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write: {e}"))?;
    let mut raw = String::new();
    stream
        .read_to_string(&mut raw)
        .map_err(|e| format!("read: {e}"))?;
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed status: {raw}"))?;
    Ok((status, raw))
}

fn wait_ready(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if let Ok((200, _)) = http_get(addr, "/healthz", None) {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("graftd failed healthz on {addr}");
}

#[test]
fn graftd_init_is_idempotent_and_graft_home_boots_strict_auth() {
    let scratch = ScratchDir::new("init-strict");
    let home = scratch.path().join("graft-home");
    let addr = free_addr();
    let listen = addr.to_string();

    let out = Command::new(graftd_bin())
        .args(["init", "--home"])
        .arg(&home)
        .args(["--listen", &listen])
        .output()
        .expect("run graftd init");
    assert!(
        out.status.success(),
        "graftd init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cfg_dir = home.join("config");
    let graftd_cfg_path = cfg_dir.join("graftd.json");
    let tokens_path = cfg_dir.join("tokens.json");
    let admin_tok_path = cfg_dir.join("admin.token");
    let spawn_cfg_path = cfg_dir.join("spawn-graft.json");
    for d in ["data", "logs", "tmp", "config"] {
        assert!(home.join(d).is_dir(), "missing dir {d}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        for d in ["data", "logs", "tmp", "config"] {
            let p = home.join(d);
            assert_eq!(
                fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o700,
                "expected 0700 on {}",
                p.display()
            );
        }
        for f in [
            &graftd_cfg_path,
            &tokens_path,
            &admin_tok_path,
            &spawn_cfg_path,
        ] {
            assert_eq!(
                fs::metadata(f).unwrap().permissions().mode() & 0o777,
                0o600,
                "expected 0600 on {}",
                f.display()
            );
        }
    }

    let admin_token = fs::read_to_string(&admin_tok_path)
        .unwrap()
        .trim()
        .to_string();
    assert!(admin_token.starts_with("ga_") && admin_token.len() == 67);

    let spawn_cfg: Value =
        serde_json::from_str(&fs::read_to_string(&spawn_cfg_path).unwrap()).unwrap();
    assert_eq!(
        spawn_cfg["url"].as_str(),
        Some(format!("http://{listen}").as_str())
    );
    assert_eq!(spawn_cfg["default_mode"].as_str(), Some("off"));
    assert_eq!(
        spawn_cfg["repos"].as_object().map(serde_json::Map::len),
        Some(0)
    );
    let spawn_token = spawn_cfg["token"].as_str().unwrap().to_string();
    assert!(spawn_token.starts_with("ga_") && spawn_token.len() == 67);
    assert_ne!(admin_token, spawn_token);

    // Output and tokens.json must NEVER contain plaintext tokens.
    let combined_out = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !combined_out.contains(&admin_token),
        "admin token leaked to init output"
    );
    assert!(
        !combined_out.contains(&spawn_token),
        "spawn token leaked to init output"
    );
    let tokens_raw = fs::read_to_string(&tokens_path).unwrap();
    assert!(
        !tokens_raw.contains(&admin_token),
        "admin token plaintext in tokens.json"
    );
    assert!(
        !tokens_raw.contains(&spawn_token),
        "spawn token plaintext in tokens.json"
    );

    // Re-running init is idempotent and preserves existing tokens verbatim.
    let out2 = Command::new(graftd_bin())
        .args(["init", "--home"])
        .arg(&home)
        .args(["--listen", "127.0.0.1:9999"])
        .output()
        .expect("re-run graftd init");
    assert!(out2.status.success());
    assert_eq!(fs::read_to_string(&tokens_path).unwrap(), tokens_raw);
    assert_eq!(
        fs::read_to_string(&admin_tok_path).unwrap().trim(),
        admin_token
    );

    // Boot graftd using ONLY GRAFT_HOME env var (zero flags).
    let child = Command::new(graftd_bin())
        .env("GRAFT_HOME", &home)
        .env_remove("GRAFT_AUTH_MODE")
        .env_remove("GRAFT_TOKENS_FILE")
        .env_remove("GRAFT_ADMIN_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn graftd with GRAFT_HOME");
    let _guard = DaemonGuard(child);
    wait_ready(addr);

    // Unauthenticated API request must be rejected with 401 (strict default).
    let (status_unauth, _) = http_get(addr, "/api/v1/repos", None).unwrap();
    assert_eq!(
        status_unauth, 401,
        "strict mode must reject unauth /api/v1/repos"
    );

    // Generated spawn-graft.json token succeeds on /api/v1/repos (200) and is least-privilege (403 on admin).
    let spawn_auth = format!("Bearer {spawn_token}");
    let (status_spawn, _) = http_get(addr, "/api/v1/repos", Some(&spawn_auth)).unwrap();
    assert_eq!(status_spawn, 200, "spawn token must access /api/v1/repos");
    let (status_spawn_admin, _) = http_get(addr, "/api/v1/auth/tokens", Some(&spawn_auth)).unwrap();
    assert_eq!(
        status_spawn_admin, 403,
        "spawn maintainer token must not access admin endpoint"
    );

    // Generated admin.token accesses admin endpoint (200).
    let admin_auth = format!("Bearer {admin_token}");
    let (status_admin, _) = http_get(addr, "/api/v1/auth/tokens", Some(&admin_auth)).unwrap();
    assert_eq!(
        status_admin, 200,
        "admin token must access /api/v1/auth/tokens"
    );

    // Explicit CLI --listen overrides graftd.json cleanly.
    let override_addr = free_addr();
    let child2 = Command::new(graftd_bin())
        .args(["--home"])
        .arg(&home)
        .args(["--listen", &override_addr.to_string(), "--data-dir"])
        .arg(scratch.path().join("override-data"))
        .env_remove("GRAFT_AUTH_MODE")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn graftd with CLI override");
    let _guard2 = DaemonGuard(child2);
    wait_ready(override_addr);
    let (status_ov, _) = http_get(override_addr, "/api/v1/repos", Some(&spawn_auth)).unwrap();
    assert_eq!(status_ov, 200);
}

fn http_get_json(addr: SocketAddr, path: &str, auth: Option<&str>) -> (u16, Value) {
    let (status, raw) = http_get(addr, path, auth).expect("http_get");
    let body = raw.split_once("\r\n\r\n").map_or("", |(_, b)| b).trim();
    let val = serde_json::from_str(body)
        .unwrap_or_else(|e| panic!("invalid JSON from {path} ({status}): {e}: {body}"));
    (status, val)
}

#[test]
fn declarative_graftd_json_and_repos_json_policy_reconciles_on_boot() {
    let scratch = ScratchDir::new("decl-policy");
    let home = scratch.path().join("graft-home");
    let addr = free_addr();
    let listen = addr.to_string();

    let init = Command::new(graftd_bin())
        .args(["init", "--home"])
        .arg(&home)
        .args(["--listen", &listen])
        .output()
        .expect("run graftd init");
    assert!(
        init.status.success(),
        "graftd init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let cfg_dir = home.join("config");
    let admin_token = fs::read_to_string(cfg_dir.join("admin.token"))
        .unwrap()
        .trim()
        .to_string();
    let admin_auth = format!("Bearer {admin_token}");

    let graftd_cfg_path = cfg_dir.join("graftd.json");
    let mut graftd_cfg: Value =
        serde_json::from_str(&fs::read_to_string(&graftd_cfg_path).unwrap()).unwrap();
    graftd_cfg["repos"] = json!([
        {
            "owner": "acme",
            "name": "policy",
            "default_branch": "main",
            "mode": "primary",
            "bundle_access": " Public_Read ",
            "required_checks": [" ci/unit ", "", "ci/lint"],
            "scan_exclude_globs": ["tests/**", "fixtures/**", "tests/**"],
            "hide_ref_prefixes": ["refs/heads/artifacts/", "refs/heads/tmp/"],
            "hotspot_paths": ["docs/api/**", "Cargo.lock"],
            "closed_change_retention_seconds": 86400
        },
        {
            "owner": "acme",
            "name": "legacy",
            "mode": "primary"
        }
    ]);
    fs::write(
        &graftd_cfg_path,
        serde_json::to_vec_pretty(&graftd_cfg).unwrap(),
    )
    .unwrap();

    fs::write(
        cfg_dir.join("repos.json"),
        serde_json::to_vec_pretty(&json!({
            "repos": {
                "acme/map-policy": {
                    "mode": "primary",
                    "bundle_access": "public_read",
                    "required_checks": ["ci/e2e"],
                    "scan_exclude_globs": ["vendor/**", "dist/**"],
                    "hide_ref_prefixes": ["refs/heads/scratch/"],
                    "hotspot_paths": ["src/core/**"],
                    "closed_change_retention_seconds": 3600
                },
                "acme/map-plain": "primary",
                "acme/map-off": "off"
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let child = Command::new(graftd_bin())
        .env("GRAFT_HOME", &home)
        .env_remove("GRAFT_AUTH_MODE")
        .env_remove("GRAFT_TOKENS_FILE")
        .env_remove("GRAFT_ADMIN_TOKEN")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn graftd with declarative policies");
    let guard = DaemonGuard(child);
    wait_ready(addr);

    let (st, pol) = http_get_json(addr, "/api/v1/repos/acme/policy", Some(&admin_auth));
    assert_eq!(st, 200, "policy repo: {pol}");
    assert_eq!(pol["bundle_access"]["kind"], "public_read");
    assert_eq!(pol["required_checks"], json!(["ci/unit", "ci/lint"]));
    assert_eq!(
        pol["scan_exclude_globs"],
        json!(["fixtures/**", "tests/**"])
    );
    assert_eq!(
        pol["hide_ref_prefixes"],
        json!(["refs/heads/artifacts/", "refs/heads/tmp/"])
    );
    assert_eq!(pol["hotspot_paths"], json!(["docs/api/**", "Cargo.lock"]));
    assert_eq!(pol["closed_change_retention_seconds"], 86400);

    let (st_leg, leg) = http_get_json(addr, "/api/v1/repos/acme/legacy", Some(&admin_auth));
    assert_eq!(st_leg, 200, "legacy repo: {leg}");
    assert!(
        leg.get("bundle_access").is_none() || leg["bundle_access"]["kind"] == "authenticated",
        "unexpected default bundle_access: {leg}"
    );
    assert!(
        leg.get("closed_change_retention_seconds").is_none()
            || leg["closed_change_retention_seconds"] == 0,
        "unexpected default retention: {leg}"
    );

    let (st_mp, mp) = http_get_json(addr, "/api/v1/repos/acme/map-policy", Some(&admin_auth));
    assert_eq!(st_mp, 200, "map-policy repo: {mp}");
    assert_eq!(mp["bundle_access"]["kind"], "public_read");
    assert_eq!(mp["required_checks"], json!(["ci/e2e"]));
    assert_eq!(mp["scan_exclude_globs"], json!(["dist/**", "vendor/**"]));
    assert_eq!(mp["hide_ref_prefixes"], json!(["refs/heads/scratch/"]));
    assert_eq!(mp["hotspot_paths"], json!(["src/core/**"]));
    assert_eq!(mp["closed_change_retention_seconds"], 3600);

    let (st_plain, _) = http_get_json(addr, "/api/v1/repos/acme/map-plain", Some(&admin_auth));
    assert_eq!(st_plain, 200);
    let (st_off, _) = http_get_json(addr, "/api/v1/repos/acme/map-off", Some(&admin_auth));
    assert_eq!(st_off, 404);

    drop(guard);

    // Fail-closed startup rejection for invalid bundle_access and control characters.
    for bad_spec in [
        json!({"owner": "acme", "name": "bad-access", "bundle_access": "everyone"}),
        json!({"owner": "acme", "name": "bad-glob", "scan_exclude_globs": ["bad\nglob"]}),
    ] {
        graftd_cfg["repos"] = json!([bad_spec]);
        fs::write(
            &graftd_cfg_path,
            serde_json::to_vec_pretty(&graftd_cfg).unwrap(),
        )
        .unwrap();
        let bad_out = Command::new(graftd_bin())
            .env("GRAFT_HOME", &home)
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_TOKENS_FILE")
            .env_remove("GRAFT_ADMIN_TOKEN")
            .output()
            .expect("spawn graftd with invalid declarative policy");
        assert!(
            !bad_out.status.success(),
            "expected fail-closed exit for {bad_spec}"
        );
    }
}
