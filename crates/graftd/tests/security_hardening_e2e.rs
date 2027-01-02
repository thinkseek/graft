//! Deterministic E2E regression proofs for P0/P1 security, DoS, RBAC, and
//! persistence hardening:
//!
//! * P0-1: Artifact digest path-traversal defense & anti-XSS response headers.
//! * P0-2: Strict `all-in-one` internal RPC fail-closed + split strict check.
//! * P0-3: Repo-scope enforcement across all HTTP APIs, tightened RBAC
//!   (`PATCH /repos`, `maintenance`, `failover`, `/auth/tokens`), and lease
//!   holder ownership on `DELETE /leases/{id}`.
//! * P0-4: Pre-auth HTTP header caps (`431`) and dedicated SSE pool so open
//!   `/events` streams cannot starve regular HTTP workers.
//! * P1-6: Token creation & revocation persistence across daemon restarts.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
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
            "graftd-hardening-{prefix}-{}-{}",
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
    fn spawn(args: &[&str], envs: &[(&str, &str)], addr: SocketAddr, log: &Path) -> Self {
        let log_file = fs::File::create(log).expect("create daemon log");
        let mut cmd = Command::new(graftd_bin());
        cmd.args(args)
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_INTERNAL_TOKEN")
            .env_remove("GRAFT_ADMIN_TOKEN")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file));
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let child = cmd.spawn().expect("spawn graftd");
        let guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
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
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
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
    if let Err(e) = stream
        .write_all(head.as_bytes())
        .and_then(|()| stream.write_all(body))
    {
        // A server that rejects a streaming upload early (401/403) and closes
        // the connection while we are still writing can surface ECONNRESET or
        // EPIPE here even though the error response is already queued; fall
        // through and read the response.
        let benign = matches!(
            e.kind(),
            std::io::ErrorKind::ConnectionReset
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionAborted
        );
        if !benign {
            return Err(format!("write: {e}"));
        }
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                break;
            }
            Err(e) => return Err(format!("read: {e}")),
        }
    }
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

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    let want = name.to_ascii_lowercase();
    headers
        .iter()
        .find(|(k, _)| k == &want)
        .map(|(_, v)| v.as_str())
}

fn api_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    value: Option<&Value>,
) -> (u16, Value, Vec<(String, String)>) {
    let body = value
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let auth = token.map(|t| format!("Bearer {t}"));
    let (code, headers, raw) = http_call(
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
    (code, parsed, headers)
}

fn sha256_hex(raw: &str) -> String {
    let mut out = String::with_capacity(64);
    for b in Sha256::digest(raw.as_bytes()) {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn token_record(id: &str, raw: &str, login: &str, kind: &str, role: &str, repos: &[&str]) -> Value {
    json!({
        "id": id,
        "token_sha256": sha256_hex(raw),
        "principal": {"kind": kind, "login": login, "role": role},
        "role": role,
        "repos": repos,
        "status": "active",
        "created_at": "2026-01-01T00:00:00Z",
    })
}

fn write_tokens(path: &Path, records: Value) {
    fs::write(path, serde_json::to_vec_pretty(&records).unwrap()).unwrap();
}

fn create_repo(addr: SocketAddr, admin: &str, owner: &str, name: &str) {
    let (code, body, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(admin),
        Some(&json!({"owner": owner, "name": name, "default_branch": "main", "mode": "primary"})),
    );
    assert_eq!(code, 201, "create {owner}/{name} failed: {body}");
}

// ---------------------------------------------------------------------------
// P0-1: Artifact digest path traversal & anti-XSS response headers
// ---------------------------------------------------------------------------

#[test]
fn p0_1_artifact_traversal_blocked_and_xss_headers_enforced() {
    let scratch = ScratchDir::new("p01");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    // Place secret at a short (<64 byte) path when possible so we can pad leading
    // slashes to construct an exact 64-byte path-traversal payload matching the
    // pre-fix `digest.len() == 64` check. In bwrap sandboxes with a long TMPDIR
    // and read-only `/tmp`, fall back to a short readable host file for the exact
    // 64-byte probe while also testing the unpadded scratch secret path.
    let secret_name = format!("gsec-{}.tok", std::process::id());
    let short_secret_candidates = [
        std::env::temp_dir().join(&secret_name),
        PathBuf::from("/tmp").join(&secret_name),
    ];
    let mut created_short_secret: Option<PathBuf> = None;
    for candidate in &short_secret_candidates {
        if candidate.to_str().is_some_and(|s| s.len() < 64)
            && fs::write(candidate, "TOP_SECRET_ADMIN_TOKEN_DO_NOT_LEAK\n").is_ok()
        {
            created_short_secret = Some(candidate.clone());
            break;
        }
    }
    let secret_path = match created_short_secret {
        Some(path) => path,
        None => {
            let fallback = scratch.path().join(&secret_name);
            fs::write(&fallback, "TOP_SECRET_ADMIN_TOKEN_DO_NOT_LEAK\n").unwrap();
            fallback
        }
    };
    struct RemoveFileGuard(PathBuf);
    impl Drop for RemoveFileGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.0);
        }
    }
    let _secret_cleanup = RemoveFileGuard(secret_path.clone());

    let admin = "hardening-p01-admin";
    let reader = "hardening-p01-reader";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([
            token_record("tok-admin", admin, "admin", "human", "admin", &[]),
            token_record("tok-reader", reader, "reader", "human", "read", &[]),
        ]),
    );

    let addr = free_addr();
    let _guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--maintenance-interval",
            "0",
        ],
        &[],
        addr,
        &scratch.path().join("graftd.log"),
    );
    create_repo(addr, admin, "org", "app");

    // Craft an exact 64-byte absolute path payload by padding leading slashes
    // (this bypassed the pre-fix `digest.len() != 64` check after `%2F` decode).
    let raw_secret = secret_path.to_str().unwrap();
    let (exact64_target, forbidden_needle) = if raw_secret.len() < 64 {
        (raw_secret, "TOP_SECRET_ADMIN_TOKEN")
    } else {
        // Always test the unpadded secret path too when TMPDIR is >= 64 bytes.
        let encoded_long = raw_secret.replace('/', "%2F");
        let (code, _, body) = http_call(
            addr,
            "GET",
            &format!("/api/v1/repos/org/app/artifacts/{encoded_long}"),
            &[],
            Some(&format!("Bearer {reader}")),
            &[],
        )
        .unwrap();
        assert_eq!(code, 404, "long path traversal digest must return 404");
        assert!(
            !String::from_utf8_lossy(&body).contains("TOP_SECRET_ADMIN_TOKEN"),
            "secret file leaked via artifact endpoint!"
        );
        ("/etc/hosts", "localhost")
    };
    assert!(
        exact64_target.len() < 64,
        "exact-64 probe path unexpectedly long"
    );
    let padded_path = format!(
        "{}{}",
        "/".repeat(64 - exact64_target.len()),
        exact64_target
    );
    assert_eq!(padded_path.len(), 64);
    let encoded_traversal = padded_path.replace('/', "%2F");

    let (code, _, body) = http_call(
        addr,
        "GET",
        &format!("/api/v1/repos/org/app/artifacts/{encoded_traversal}"),
        &[],
        Some(&format!("Bearer {reader}")),
        &[],
    )
    .unwrap();
    assert_eq!(code, 404, "path traversal digest must return 404");
    assert!(
        !String::from_utf8_lossy(&body).contains(forbidden_needle),
        "secret file leaked via artifact endpoint!"
    );

    // Non-hex 64-byte string must also return 404.
    let (code, _, _) = http_call(
        addr,
        "GET",
        &format!("/api/v1/repos/org/app/artifacts/{}", "z".repeat(64)),
        &[],
        Some(&format!("Bearer {reader}")),
        &[],
    )
    .unwrap();
    assert_eq!(code, 404);

    // Upload active HTML and SVG payloads and confirm download neutralizes XSS.
    for (ct, fname, payload) in [
        (
            "text/html; charset=utf-8",
            "evil%22%3B%0D%0A.html",
            b"<html><script>alert(1)</script></html>".as_slice(),
        ),
        (
            "image/svg+xml",
            "vector.svg",
            b"<svg onload=alert(1)></svg>".as_slice(),
        ),
    ] {
        let (code, _, raw) = http_call(
            addr,
            "POST",
            &format!("/api/v1/repos/org/app/artifacts?filename={fname}"),
            &[("Content-Type", ct)],
            Some(&format!("Bearer {admin}")),
            payload,
        )
        .unwrap();
        assert_eq!(
            code,
            201,
            "upload {ct} failed: {}",
            String::from_utf8_lossy(&raw)
        );
        let meta: Value = serde_json::from_slice(&raw).unwrap();
        let digest = meta["digest"].as_str().unwrap();

        let (code, headers, dl) = http_call(
            addr,
            "GET",
            &format!("/api/v1/repos/org/app/artifacts/{digest}"),
            &[],
            Some(&format!("Bearer {reader}")),
            &[],
        )
        .unwrap();
        assert_eq!(code, 200);
        assert_eq!(dl, payload);
        assert_eq!(
            header_val(&headers, "content-type"),
            Some("application/octet-stream"),
            "active content type {ct} must downgrade to application/octet-stream"
        );
        assert_eq!(
            header_val(&headers, "x-content-type-options"),
            Some("nosniff")
        );
        assert_eq!(
            header_val(&headers, "content-security-policy"),
            Some("default-src 'none'; sandbox")
        );
        let disp = header_val(&headers, "content-disposition").expect("content-disposition");
        assert!(disp.starts_with("attachment; filename=\""));
        assert!(!disp.contains('\r') && !disp.contains('\n'));
    }
}

// ---------------------------------------------------------------------------
// P0-2: Strict all-in-one internal RPC fail-closed + split strict enforcement
// ---------------------------------------------------------------------------

#[test]
fn p0_2_internal_routes_fail_closed_in_strict_all_in_one() {
    let scratch = ScratchDir::new("p02");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let admin = "hardening-p02-admin";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([token_record(
            "tok-admin",
            admin,
            "admin",
            "human",
            "admin",
            &[]
        )]),
    );

    let addr = free_addr();
    // Deliberately omit `--internal-token` in strict all-in-one mode.
    let _guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--maintenance-interval",
            "0",
        ],
        &[],
        addr,
        &scratch.path().join("graftd.log"),
    );
    create_repo(addr, admin, "org", "app");

    // Unauthenticated internal DP & CP endpoints MUST reject with 403.
    for (method, path, body) in [
        ("POST", "/internal/dp/git/refs", br#"{"owner":"org","name":"app"}"#.as_slice()),
        ("POST", "/internal/dp/repos/ensure", br#"{"owner":"org","name":"evil"}"#.as_slice()),
        ("POST", "/internal/cp/authorize", br#"{"owner":"org","name":"app","service":"git-upload-pack","actor":"a","view":"default","authorization":""}"#.as_slice()),
        ("POST", "/internal/cp/hook", br#"{"owner":"org","name":"app","updates":[]}"#.as_slice()),
        ("POST", "/internal/cp/hooks", br#"{"owner":"org","name":"app","updates":[]}"#.as_slice()),
        ("POST", "/internal/dp/hook-bridge", br#"{"owner":"org","name":"app","updates":[]}"#.as_slice()),
    ] {
        let (code, _, _) = http_call(
            addr,
            method,
            path,
            &[("Content-Type", "application/json")],
            None,
            body,
        )
        .unwrap();
        assert_eq!(code, 403, "{method} {path} must reject unauth call with 403");

        // Empty or wrong internal token header must also reject with 403.
        let (code, _, _) = http_call(
            addr,
            method,
            path,
            &[
                ("Content-Type", "application/json"),
                ("X-Graft-Internal-Token", ""),
            ],
            None,
            body,
        )
        .unwrap();
        assert_eq!(code, 403, "{method} {path} must reject empty internal token");
    }

    // Split strict roles without `--internal-token` must refuse to start.
    for (role, extra_flag, extra_val) in [
        ("control-plane", "--dp-url", "http://127.0.0.1:9999"),
        ("data-plane", "--cp-url", "http://127.0.0.1:9999"),
    ] {
        let out = Command::new(graftd_bin())
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_INTERNAL_TOKEN")
            .args([
                "--role",
                role,
                "--listen",
                "127.0.0.1:0",
                "--data-dir",
                data_dir.to_str().unwrap(),
                extra_flag,
                extra_val,
            ])
            .output()
            .expect("run graftd");
        assert!(
            !out.status.success(),
            "split {role} in strict mode without --internal-token must fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--internal-token"),
            "expected clear --internal-token error, got: {stderr}"
        );
    }
}

// ---------------------------------------------------------------------------
// P0-3: Repo-scope enforcement, tightened RBAC, lease holder ownership
// ---------------------------------------------------------------------------

#[test]
fn p0_3_repo_scope_rbac_and_lease_ownership_enforced() {
    let scratch = ScratchDir::new("p03");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let admin = "hardening-p03-admin";
    let maint = "hardening-p03-maint";
    let scoped_writer = "hardening-p03-scoped-w1";
    let other_writer = "hardening-p03-other-w2";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([
            token_record("tok-admin", admin, "admin", "human", "admin", &[]),
            token_record("tok-maint", maint, "maint", "human", "maintainer", &[]),
            token_record(
                "tok-scoped",
                scoped_writer,
                "agent-one",
                "agent",
                "write",
                &["org/allowed"],
            ),
            token_record(
                "tok-other",
                other_writer,
                "agent-two",
                "agent",
                "write",
                &[]
            ),
        ]),
    );

    let addr = free_addr();
    let _guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--maintenance-interval",
            "0",
        ],
        &[],
        addr,
        &scratch.path().join("graftd.log"),
    );

    create_repo(addr, admin, "org", "allowed");
    create_repo(addr, admin, "org", "secret");

    // 1) Repo-scoped token sees ONLY org/allowed in /repos and /metrics.
    let (code, repos, _) = api_json(addr, "GET", "/api/v1/repos", Some(scoped_writer), None);
    assert_eq!(code, 200);
    let names: Vec<&str> = repos
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["name"].as_str())
        .collect();
    assert_eq!(names, vec!["allowed"]);

    let (code, metrics, _) = api_json(addr, "GET", "/api/v1/metrics", Some(scoped_writer), None);
    assert_eq!(code, 200);
    let m_repos: Vec<&str> = metrics["repos"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|r| r["repo"].as_str())
        .collect();
    assert_eq!(m_repos, vec!["org/allowed"]);

    // 2) Cross-repo endpoints must return 403 for the scoped token.
    for (method, path, body) in [
        ("GET", "/api/v1/repos/org/secret", None),
        ("GET", "/api/v1/repos/org/secret/changes", None),
        ("GET", "/api/v1/repos/org/secret/leases", None),
        ("GET", "/api/v1/repos/org/secret/artifacts", None),
        ("GET", "/api/v1/repos/org/secret/events", None),
        ("GET", "/api/v1/persona/repos/org/secret/dashboard", None),
        ("GET", "/api/v1/federation/repos/org/secret/status", None),
        (
            "POST",
            "/api/v1/repos/org/secret/leases",
            Some(json!({"scope_kind":"issue","scope_value":"42"})),
        ),
        (
            "POST",
            "/api/v1/repos",
            Some(json!({"owner":"org","name":"unscoped-new"})),
        ),
    ] {
        let (code, _, _) = api_json(addr, method, path, Some(scoped_writer), body.as_ref());
        assert_eq!(code, 403, "scoped token must get 403 on {method} {path}");
    }

    // Allowed repo succeeds.
    let (code, _, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/org/allowed",
        Some(scoped_writer),
        None,
    );
    assert_eq!(code, 200);

    // 3) Tightened RBAC: Write rejected on PATCH /repos, maintenance, failover, /auth/tokens.
    for (method, path, body) in [
        (
            "PATCH",
            "/api/v1/repos/org/allowed",
            Some(json!({"reject_ai_trailer": true})),
        ),
        (
            "POST",
            "/api/v1/repos/org/allowed/maintenance",
            Some(json!({})),
        ),
        (
            "POST",
            "/api/v1/federation/repos/org/allowed/failover",
            Some(json!({})),
        ),
        ("GET", "/api/v1/auth/tokens", None),
        (
            "POST",
            "/api/v1/auth/tokens",
            Some(json!({"login":"x","role":"read"})),
        ),
        ("DELETE", "/api/v1/auth/tokens/tok-other", None),
    ] {
        let (code, _, _) = api_json(addr, method, path, Some(scoped_writer), body.as_ref());
        assert_eq!(code, 403, "Write role must get 403 on {method} {path}");
    }

    // Maintainer succeeds on PATCH /repos & maintenance, still 403 on /auth/tokens.
    let (code, _, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/org/allowed",
        Some(maint),
        Some(&json!({"reject_ai_trailer": true})),
    );
    assert_eq!(code, 200);
    let (code, _, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/org/allowed/maintenance",
        Some(maint),
        Some(&json!({})),
    );
    assert_eq!(code, 200);
    let (code, _, _) = api_json(addr, "GET", "/api/v1/auth/tokens", Some(maint), None);
    assert_eq!(code, 403);

    // 4) Lease ownership on DELETE: another writer gets 403; holder & maintainer get 200.
    let (code, lease, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/org/allowed/leases",
        Some(scoped_writer),
        Some(&json!({"scope_kind":"issue","scope_value":"100"})),
    );
    assert_eq!(code, 201);
    let lease_id = lease["id"].as_str().unwrap();

    let (code, _, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/org/allowed/leases/{lease_id}"),
        Some(other_writer),
        None,
    );
    assert_eq!(
        code, 403,
        "other Write principal must not release someone else's lease"
    );

    let (code, _, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/org/allowed/leases/{lease_id}"),
        Some(scoped_writer),
        None,
    );
    assert_eq!(code, 200, "lease holder must be able to release own lease");

    // Re-claim and verify Maintainer can override release.
    let (code, lease2, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/org/allowed/leases",
        Some(scoped_writer),
        Some(&json!({"scope_kind":"issue","scope_value":"101"})),
    );
    assert_eq!(code, 201);
    let lease2_id = lease2["id"].as_str().unwrap();
    let (code, _, _) = api_json(
        addr,
        "DELETE",
        &format!("/api/v1/repos/org/allowed/leases/{lease2_id}"),
        Some(maint),
        None,
    );
    assert_eq!(
        code, 200,
        "Maintainer must be able to override-release lease"
    );
}

// ---------------------------------------------------------------------------
// P0-4: Pre-auth header caps (431) & SSE pool non-starvation
// ---------------------------------------------------------------------------

#[test]
fn p0_4_header_caps_return_431_and_sse_does_not_starve_workers() {
    let scratch = ScratchDir::new("p04");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let admin = "hardening-p04-admin";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([token_record(
            "tok-admin",
            admin,
            "admin",
            "human",
            "admin",
            &[]
        )]),
    );

    let addr = free_addr();
    // Tiny regular worker cap (`GRAFT_MAX_HTTP_CONNS=4`) to prove SSE streams
    // run on the dedicated SSE pool and NEVER pin regular workers.
    let _guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--maintenance-interval",
            "0",
        ],
        &[("GRAFT_MAX_HTTP_CONNS", "4"), ("GRAFT_MAX_SSE_CONNS", "32")],
        addr,
        &scratch.path().join("graftd.log"),
    );
    create_repo(addr, admin, "org", "stream");

    // 1) Oversized single header line (> 16 KiB) -> HTTP 431 pre-auth.
    {
        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let giant = "A".repeat(20 * 1024);
        let req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\nX-Giant: {giant}\r\n\r\n");
        let _ = stream.write_all(req.as_bytes());
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        let status_line = String::from_utf8_lossy(&resp);
        assert!(
            status_line.starts_with("HTTP/1.1 431 "),
            "expected 431 for oversized header line, got: {}",
            status_line.lines().next().unwrap_or("")
        );
    }

    // 2) Too many headers (> 128) -> HTTP 431 pre-auth.
    {
        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut req = format!("GET /healthz HTTP/1.1\r\nHost: {addr}\r\n");
        for i in 0..140 {
            req.push_str(&format!("X-H-{i}: v\r\n"));
        }
        req.push_str("\r\n");
        let _ = stream.write_all(req.as_bytes());
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        let status_line = String::from_utf8_lossy(&resp);
        assert!(
            status_line.starts_with("HTTP/1.1 431 "),
            "expected 431 for >128 headers, got: {}",
            status_line.lines().next().unwrap_or("")
        );
    }

    // 3) Hold 12 live SSE streams open (3x regular HTTP worker cap = 4).
    let mut sse_streams = Vec::new();
    for _ in 0..12 {
        let mut stream = TcpStream::connect(addr).unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let req = format!(
            "GET /api/v1/repos/org/stream/events HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {admin}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).unwrap();
        let mut reader = BufReader::new(stream);
        let mut status = String::new();
        reader.read_line(&mut status).unwrap();
        assert!(status.starts_with("HTTP/1.1 200 "), "SSE status: {status}");
        // Read through headers and the initial `: connected to ...` SSE frame.
        let mut saw_connected = false;
        for _ in 0..32 {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line.starts_with(": connected to ") {
                saw_connected = true;
                break;
            }
        }
        assert!(saw_connected, "expected initial connected SSE event");
        sse_streams.push(reader);
    }

    // Regular requests must still complete fast while all 12 SSE streams stay open.
    let started = Instant::now();
    for _ in 0..8 {
        let (code, _, _) = http_call(addr, "GET", "/healthz", &[], None, &[]).unwrap();
        assert_eq!(code, 200);
        let (code, _, _) = api_json(addr, "GET", "/api/v1/repos", Some(admin), None);
        assert_eq!(code, 200);
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "regular requests were delayed by open SSE streams: {:?}",
        started.elapsed()
    );
    drop(sse_streams);
}

// ---------------------------------------------------------------------------
// P1-6: Token creation & revocation persistence across daemon restarts
// ---------------------------------------------------------------------------

#[test]
fn p1_6_token_create_and_revoke_persist_across_restart() {
    let scratch = ScratchDir::new("p16");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    let admin = "hardening-p16-admin";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([token_record(
            "tok-admin",
            admin,
            "admin",
            "human",
            "admin",
            &[]
        )]),
    );

    let spawn_once = |addr: SocketAddr, log_name: &str| {
        DaemonGuard::spawn(
            &[
                "--role",
                "all-in-one",
                "--listen",
                &addr.to_string(),
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--tokens-file",
                tokens_path.to_str().unwrap(),
                "--maintenance-interval",
                "0",
            ],
            &[("GRAFT_ADMIN_TOKEN", "env-bootstrap-secret-for-test")],
            addr,
            &scratch.path().join(log_name),
        )
    };

    // Boot 1: create token & check invalid role rejection.
    let addr1 = free_addr();
    let guard1 = spawn_once(addr1, "graftd-1.log");

    let (code, _, _) = api_json(
        addr1,
        "POST",
        "/api/v1/auth/tokens",
        Some(admin),
        Some(&json!({"login":"typo-bot","role":"read-only"})),
    );
    assert_eq!(code, 400, "invalid role string must be rejected with 400");

    let (code, created, _) = api_json(
        addr1,
        "POST",
        "/api/v1/auth/tokens",
        Some(admin),
        Some(&json!({"login":"ci-reader","role":"read","repos":["org/app"],"kind":"agent"})),
    );
    assert_eq!(code, 201, "create token failed: {created}");
    let new_id = created["id"].as_str().unwrap().to_string();
    let new_raw = created["token"].as_str().unwrap().to_string();

    // Token works immediately and tokens.json contains only its digest (0600).
    let (code, who, _) = api_json(addr1, "GET", "/api/v1/auth/whoami", Some(&new_raw), None);
    assert_eq!(code, 200);
    assert_eq!(who["login"], "ci-reader");

    let disk_raw = fs::read_to_string(&tokens_path).unwrap();
    assert!(
        !disk_raw.contains(&new_raw),
        "plaintext token written to tokens.json!"
    );
    assert!(
        !disk_raw.contains("env-admin"),
        "ephemeral env-admin persisted to tokens.json!"
    );
    assert!(disk_raw.contains(&new_id));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&tokens_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "tokens.json must have 0600 permissions");
    }

    // Cannot revoke bootstrap env-admin via API.
    let (code, _, _) = api_json(
        addr1,
        "DELETE",
        "/api/v1/auth/tokens/env-admin",
        Some(admin),
        None,
    );
    assert_eq!(code, 400);

    drop(guard1);

    // Boot 2: created token survives restart; revoke it and confirm immediate 401.
    let addr2 = free_addr();
    let guard2 = spawn_once(addr2, "graftd-2.log");

    let (code, who2, _) = api_json(addr2, "GET", "/api/v1/auth/whoami", Some(&new_raw), None);
    assert_eq!(code, 200, "persisted token must survive restart");
    assert_eq!(who2["login"], "ci-reader");

    let (code, rev, _) = api_json(
        addr2,
        "DELETE",
        &format!("/api/v1/auth/tokens/{new_id}"),
        Some(admin),
        None,
    );
    assert_eq!(code, 200, "revoke failed: {rev}");
    assert_eq!(rev["revoked"], true);

    let (code, _, _) = api_json(addr2, "GET", "/api/v1/auth/whoami", Some(&new_raw), None);
    assert_eq!(code, 401, "revoked token must be rejected immediately");

    drop(guard2);

    // Boot 3: revocation persists across restart.
    let addr3 = free_addr();
    let _guard3 = spawn_once(addr3, "graftd-3.log");

    let (code, _, _) = api_json(addr3, "GET", "/api/v1/auth/whoami", Some(&new_raw), None);
    assert_eq!(
        code, 401,
        "revoked token must remain rejected after restart"
    );
}

// ---------------------------------------------------------------------------
// Round-2 hardening: git option injection (P0-1 / P1-2) and webhook SSRF
// ---------------------------------------------------------------------------

#[test]
fn round2_git_option_injection_rce_and_revision_output_overwrite_blocked() {
    let scratch = ScratchDir::new("r2git");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let admin = "round2-admin-token";
    let writer = "round2-writer-token";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([
            token_record("tok-admin", admin, "admin", "human", "admin", &[]),
            token_record("tok-writer", writer, "writer", "agent", "write", &[]),
        ]),
    );
    let addr = free_addr();
    let _guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--maintenance-interval",
            "0",
        ],
        &[],
        addr,
        &scratch.path().join("graftd.log"),
    );
    create_repo(addr, admin, "org", "inj");

    let marker = std::env::temp_dir().join(format!("graft-r2-pwn-{}", std::process::id()));
    let _ = fs::remove_file(&marker);
    let marker_str = marker.to_str().unwrap().to_string();

    // P0-1: federation/sync peer_git_url option injection is rejected before git.
    let (code, body, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/org/inj/federation/sync",
        Some(admin),
        Some(&json!({"peer_git_url": format!("--upload-pack=sh -c 'touch {marker_str}'")})),
    );
    assert_eq!(
        code, 400,
        "peer_git_url option injection must be 400: {body}"
    );
    assert!(!marker.exists(), "git RCE payload must never execute");

    // Write role cannot invoke federation sync at all (Maintainer gate).
    let (code, _, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/org/inj/federation/sync",
        Some(writer),
        Some(&json!({"peer_git_url": "https://example.com/org/inj.git"})),
    );
    assert_eq!(
        code, 403,
        "Write must not pass federation sync Maintainer gate"
    );

    // upstream_url validation on create and update rejects option injection.
    let (code, body, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos",
        Some(admin),
        Some(&json!({
            "owner": "org",
            "name": "badurl",
            "mode": "shadow_read_only",
            "upstream_url": format!("--upload-pack=sh -c 'touch {marker_str}'")
        })),
    );
    assert_eq!(
        code, 400,
        "malicious upstream_url create must be 400: {body}"
    );
    let (code, body, _) = api_json(
        addr,
        "PATCH",
        "/api/v1/repos/org/inj",
        Some(admin),
        Some(&json!({
            "mode": "shadow_read_only",
            "upstream_url": format!("--upload-pack=sh -c 'touch {marker_str}'")
        })),
    );
    assert_eq!(
        code, 400,
        "malicious upstream_url PATCH must be 400: {body}"
    );
    assert!(!marker.exists(), "git RCE payload must never execute");

    // P1-2: encoded --output= revision must not create/overwrite the target file.
    let encoded = marker_str.replace('/', "%2F");
    let (code, _, body) = http_call(
        addr,
        "GET",
        &format!("/api/v1/repos/org/inj/git/commits/--output={encoded}"),
        &[],
        Some(&format!("Bearer {admin}")),
        &[],
    )
    .unwrap();
    assert!(
        code == 400 || code == 404,
        "option-injection revision must be 400/404, got {code}: {}",
        String::from_utf8_lossy(&body)
    );
    assert!(
        !marker.exists(),
        "git show --output= must never create or truncate the target file"
    );

    // Change creation also rejects non-hex option-injection OIDs.
    let (code, body, _) = api_json(
        addr,
        "POST",
        "/api/v1/repos/org/inj/changes",
        Some(writer),
        Some(&json!({
            "title": "malicious oid",
            "source_ref": "refs/heads/x",
            "head_oid": format!("--output={marker_str}")
        })),
    );
    assert_eq!(code, 400, "malicious head_oid must be rejected: {body}");
    assert!(!marker.exists());

    // P1-3: webhook creation blocks loopback/metadata SSRF by default.
    for url in [
        "http://127.0.0.1:9/hook",
        "http://169.254.169.254/latest/meta-data/",
    ] {
        let (code, body, _) = api_json(
            addr,
            "POST",
            "/api/v1/repos/org/inj/webhooks",
            Some(admin),
            Some(&json!({"url": url, "events": ["change.opened"]})),
        );
        assert_eq!(
            code, 400,
            "webhook {url} must be blocked by default: {body}"
        );
    }
}

// ---------------------------------------------------------------------------
// P0-1: Split CP->DP proxy target reconstruction blocks internal RPC smuggling
// ---------------------------------------------------------------------------

#[test]
fn p0_1_split_proxy_query_authority_hijack_cannot_reach_internal_dp() {
    let scratch = ScratchDir::new("split-target");
    let admin = "split-target-admin";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([token_record(
            "tok-admin",
            admin,
            "admin",
            "human",
            "admin",
            &[]
        )]),
    );
    let cp_data = scratch.path().join("cp");
    let dp_data = scratch.path().join("dp");
    fs::create_dir_all(&cp_data).unwrap();
    fs::create_dir_all(&dp_data).unwrap();
    let cp_addr = free_addr();
    let dp_addr = free_addr();
    let cp_url = format!("http://{cp_addr}");
    let dp_url = format!("http://{dp_addr}");
    let internal = "split-target-internal-token";

    let _dp = DaemonGuard::spawn(
        &[
            "--role",
            "data-plane",
            "--listen",
            &dp_addr.to_string(),
            "--data-dir",
            dp_data.to_str().unwrap(),
            "--cp-url",
            &cp_url,
            "--internal-token",
            internal,
            "--auth-mode",
            "strict",
        ],
        &[],
        dp_addr,
        &scratch.path().join("dp.log"),
    );
    let _cp = DaemonGuard::spawn(
        &[
            "--role",
            "control-plane",
            "--listen",
            &cp_addr.to_string(),
            "--data-dir",
            cp_data.to_str().unwrap(),
            "--dp-url",
            &dp_url,
            "--internal-token",
            internal,
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--auth-mode",
            "strict",
            "--maintenance-interval",
            "0",
            "--shadow-interval",
            "0",
        ],
        &[],
        cp_addr,
        &scratch.path().join("cp.log"),
    );
    create_repo(cp_addr, admin, "org", "app");

    // Unauthenticated client tries to smuggle an internal DP RPC path via the
    // query string's :// authority. Even with the proxy's internal token, the
    // DP must see the git path and enforce git authorization (401/403).
    let exploit = "/org/app/git-receive-pack?x=http://h/internal/dp/git/refs";
    let (code, _hdrs, body) = http_call(
        cp_addr,
        "POST",
        exploit,
        &[("Content-Type", "application/json")],
        None,
        br#"{"owner":"org","name":"app"}"#,
    )
    .unwrap();
    assert!(
        code == 401 || code == 403,
        "split-role unauth internal RPC smuggle must return 401/403, got {code}: {}",
        String::from_utf8_lossy(&body)
    );

    let exploit2 = "/org/app/git-upload-pack?x=https://evil/internal/dp/repos/ensure";
    let (code2, _, body2) = http_call(
        cp_addr,
        "POST",
        exploit2,
        &[("Content-Type", "application/json")],
        None,
        br#"{"owner":"org","name":"evil"}"#,
    )
    .unwrap();
    assert!(
        code2 == 401 || code2 == 403,
        "split-role unauth internal RPC smuggle must return 401/403, got {code2}: {}",
        String::from_utf8_lossy(&body2)
    );

    // Legitimate split-role git smart-HTTP proxying still authorizes via the
    // client's Authorization header (no internal token injected to DP git).
    let auth = format!("Bearer {admin}");
    let (code, headers, body) = http_call(
        cp_addr,
        "GET",
        "/org/app.git/info/refs?service=git-upload-pack",
        &[],
        Some(&auth),
        &[],
    )
    .unwrap();
    assert_eq!(
        code,
        200,
        "split-role authenticated git info/refs must work: {}",
        String::from_utf8_lossy(&body)
    );
    assert_eq!(
        header_val(&headers, "content-type"),
        Some("application/x-git-upload-pack-advertisement")
    );
}

// ---------------------------------------------------------------------------
// Audit 91: DevOpen-with-tokens Git/LFS/artifact/internal-RPC fail-closed
// ---------------------------------------------------------------------------

#[test]
fn p0_2_dev_open_with_tokens_blocks_git_lfs_artifacts_and_internal_rpc() {
    let scratch = ScratchDir::new("p02devopen");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let admin = "audit91-admin";
    let writer = "audit91-writer";
    let reader = "audit91-reader";
    let other = "audit91-other";
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([
            token_record("tok-admin", admin, "admin", "human", "admin", &[]),
            token_record(
                "tok-writer",
                writer,
                "writer",
                "human",
                "write",
                &["org/app"]
            ),
            token_record(
                "tok-reader",
                reader,
                "reader",
                "human",
                "read",
                &["org/app"]
            ),
            token_record(
                "tok-other",
                other,
                "other",
                "human",
                "write",
                &["org/secret"]
            ),
        ]),
    );
    let addr = free_addr();
    // DevOpen + tokens with NO --internal-token: daemon must synthesize one and
    // keep every token-protected surface fail-closed.
    let _guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--auth-mode",
            "dev-open",
            "--tokens-file",
            tokens_path.to_str().unwrap(),
            "--maintenance-interval",
            "0",
            "--shadow-interval",
            "0",
        ],
        &[],
        addr,
        &scratch.path().join("graftd.log"),
    );
    create_repo(addr, admin, "org", "app");
    create_repo(addr, admin, "org", "secret");

    // Internal RPC surface rejects empty/absent/wrong internal tokens.
    for (method, path, body) in [
        (
            "POST",
            "/internal/dp/repos/ensure",
            br#"{"owner":"org","name":"evil"}"#.as_slice(),
        ),
        (
            "POST",
            "/internal/dp/git/refs",
            br#"{"owner":"org","name":"app"}"#.as_slice(),
        ),
        (
            "POST",
            "/internal/cp/authorize",
            br#"{"owner":"org","name":"app","service":"git-upload-pack","actor":"a","view":"default","authorization":""}"#.as_slice(),
        ),
        (
            "POST",
            "/internal/cp/hook",
            br#"{"kind":"post-receive","repo":"org/app","actor":"a","updates":[]}"#.as_slice(),
        ),
    ] {
        let (code, _, _) = http_call(
            addr,
            method,
            path,
            &[("Content-Type", "application/json")],
            None,
            body,
        )
        .unwrap();
        assert_eq!(code, 403, "{method} {path} must reject unauthenticated call");
        let (code, _, _) = http_call(
            addr,
            method,
            path,
            &[
                ("Content-Type", "application/json"),
                ("X-Graft-Internal-Token", ""),
            ],
            None,
            body,
        )
        .unwrap();
        assert_eq!(code, 403, "{method} {path} must reject empty internal token");
    }

    // Git smart HTTP: anonymous 401, invalid 401, wrong scope 403, low role 403.
    let info = "/org/app.git/info/refs?service=git-upload-pack";
    let (code, _, _) = http_call(addr, "GET", info, &[], None, &[]).unwrap();
    assert_eq!(code, 401, "anonymous git info/refs must be 401");
    let (code, _, _) = http_call(addr, "GET", info, &[], Some("Bearer not-a-token"), &[]).unwrap();
    assert_eq!(code, 401, "invalid token git info/refs must be 401");
    let (code, _, _) = http_call(
        addr,
        "GET",
        "/org/secret.git/info/refs?service=git-upload-pack",
        &[],
        Some(&format!("Bearer {reader}")),
        &[],
    )
    .unwrap();
    assert_eq!(code, 403, "out-of-scope git info/refs must be 403");
    let (code, _, _) = http_call(
        addr,
        "GET",
        "/org/app.git/info/refs?service=git-receive-pack",
        &[],
        Some(&format!("Bearer {reader}")),
        &[],
    )
    .unwrap();
    assert_eq!(code, 403, "Read token receive-pack must be 403");
    let (code, _, _) = http_call(
        addr,
        "GET",
        info,
        &[],
        Some(&format!("Bearer {reader}")),
        &[],
    )
    .unwrap();
    assert_eq!(code, 200, "in-scope Read token upload-pack must succeed");

    // LFS batch API: anonymous 401, Read upload 403.
    let lfs_path = "/org/app.git/info/lfs/objects/batch";
    let lfs_body = br#"{"operation":"upload","transfers":["basic"],"objects":[{"oid":"0000000000000000000000000000000000000000000000000000000000000000","size":1}]}"#;
    let (code, _, _) = http_call(
        addr,
        "POST",
        lfs_path,
        &[("Content-Type", "application/vnd.git-lfs+json")],
        None,
        lfs_body,
    )
    .unwrap();
    assert_eq!(code, 401, "anonymous LFS batch must be 401");
    let (code, _, _) = http_call(
        addr,
        "POST",
        lfs_path,
        &[("Content-Type", "application/vnd.git-lfs+json")],
        Some(&format!("Bearer {reader}")),
        lfs_body,
    )
    .unwrap();
    assert_eq!(code, 403, "Read token LFS upload must be 403");

    // Streaming CAS artifact upload/download: anonymous/invalid 401, low role
    // or out-of-scope 403, in-scope Write 201.
    let art_path = "/api/v1/repos/org/app/artifacts?filename=a.txt";
    let (code, _, _) = http_call(
        addr,
        "POST",
        art_path,
        &[("Content-Type", "application/octet-stream")],
        None,
        b"artifact-data",
    )
    .unwrap();
    assert_eq!(code, 401, "anonymous artifact upload must be 401");
    let (code, _, _) = http_call(
        addr,
        "POST",
        art_path,
        &[("Content-Type", "application/octet-stream")],
        Some("Bearer bogus"),
        b"artifact-data",
    )
    .unwrap();
    assert_eq!(code, 401, "invalid-token artifact upload must be 401");
    let (code, _, _) = http_call(
        addr,
        "POST",
        art_path,
        &[("Content-Type", "application/octet-stream")],
        Some(&format!("Bearer {reader}")),
        b"artifact-data",
    )
    .unwrap();
    assert_eq!(code, 403, "Read token artifact upload must be 403");
    let (code, _, _) = http_call(
        addr,
        "POST",
        art_path,
        &[("Content-Type", "application/octet-stream")],
        Some(&format!("Bearer {other}")),
        b"artifact-data",
    )
    .unwrap();
    assert_eq!(code, 403, "out-of-scope Write artifact upload must be 403");
    let (code, _, raw) = http_call(
        addr,
        "POST",
        art_path,
        &[("Content-Type", "application/octet-stream")],
        Some(&format!("Bearer {writer}")),
        b"artifact-data",
    )
    .unwrap();
    assert_eq!(
        code,
        201,
        "in-scope Write artifact upload must succeed: {}",
        String::from_utf8_lossy(&raw)
    );
}

#[test]
fn p0_2_split_roles_with_tokens_require_internal_token() {
    let scratch = ScratchDir::new("p02split");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let tokens_path = scratch.path().join("tokens.json");
    write_tokens(
        &tokens_path,
        json!([token_record(
            "tok-admin",
            "audit91-split-admin",
            "admin",
            "human",
            "admin",
            &[]
        )]),
    );
    for (role, extra_flag, extra_val) in [
        ("control-plane", "--dp-url", "http://127.0.0.1:9999"),
        ("data-plane", "--cp-url", "http://127.0.0.1:9999"),
    ] {
        let out = Command::new(graftd_bin())
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_INTERNAL_TOKEN")
            .env_remove("GRAFT_ADMIN_TOKEN")
            .args([
                "--role",
                role,
                "--listen",
                "127.0.0.1:0",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--auth-mode",
                "dev-open",
                "--tokens-file",
                tokens_path.to_str().unwrap(),
                extra_flag,
                extra_val,
            ])
            .output()
            .expect("run graftd");
        assert!(
            !out.status.success(),
            "split {role} in dev-open with tokens and no --internal-token must fail"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("--internal-token"),
            "expected clear --internal-token error, got: {stderr}"
        );
    }
    // GRAFT_ADMIN_TOKEN in a split role is also a token source and must demand
    // an internal token.
    let out = Command::new(graftd_bin())
        .env_remove("GRAFT_AUTH_MODE")
        .env_remove("GRAFT_INTERNAL_TOKEN")
        .env("GRAFT_ADMIN_TOKEN", "audit91-env-admin")
        .args([
            "--role",
            "control-plane",
            "--listen",
            "127.0.0.1:0",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--auth-mode",
            "dev-open",
            "--dp-url",
            "http://127.0.0.1:9999",
        ])
        .output()
        .expect("run graftd");
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--internal-token"), "stderr: {stderr}");

    // Split roles unconditionally require a non-empty --internal-token, even
    // in dev-open with no tokens configured: a split DP must never ignore
    // CP's token protection.
    for (role, extra_flag, extra_val) in [
        ("control-plane", "--dp-url", "http://127.0.0.1:9999"),
        ("data-plane", "--cp-url", "http://127.0.0.1:9999"),
    ] {
        let out = Command::new(graftd_bin())
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_INTERNAL_TOKEN")
            .env_remove("GRAFT_ADMIN_TOKEN")
            .args([
                "--role",
                role,
                "--listen",
                "127.0.0.1:0",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--auth-mode",
                "dev-open",
                extra_flag,
                extra_val,
            ])
            .output()
            .expect("run graftd");
        assert!(
            !out.status.success(),
            "split {role} in dev-open without --internal-token must refuse to start"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("--internal-token"), "stderr: {stderr}");
        let out = Command::new(graftd_bin())
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("GRAFT_INTERNAL_TOKEN")
            .env_remove("GRAFT_ADMIN_TOKEN")
            .args([
                "--role",
                role,
                "--listen",
                "127.0.0.1:0",
                "--data-dir",
                data_dir.to_str().unwrap(),
                "--auth-mode",
                "dev-open",
                extra_flag,
                extra_val,
                "--internal-token",
                "   ",
            ])
            .output()
            .expect("run graftd");
        assert!(
            !out.status.success(),
            "split {role} with whitespace --internal-token must refuse to start"
        );
    }
}

#[test]
fn p0_1_dev_open_all_in_one_mints_token_and_keeps_internal_rpc_closed() {
    let scratch = ScratchDir::new("p01mint");
    let data_dir = scratch.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let addr = free_addr();
    let _guard = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--auth-mode",
            "dev-open",
            "--maintenance-interval",
            "0",
            "--shadow-interval",
            "0",
        ],
        &[],
        addr,
        &scratch.path().join("graftd.log"),
    );

    // Bootstrap the first admin token at runtime while zero tokens exist.
    let (code, minted, _) = api_json(
        addr,
        "POST",
        "/api/v1/auth/tokens",
        None,
        Some(&json!({"login": "mint-admin", "role": "admin"})),
    );
    assert_eq!(code, 201, "dev-open token mint must succeed: {minted}");
    let admin = minted["token"]
        .as_str()
        .expect("mint response carries raw token")
        .to_string();

    // After the runtime token mint, /internal/dp/* must be fail-closed.
    let update_ref_body = json!({
        "owner": "org",
        "name": "app",
        "ref": "refs/heads/main",
        "new_oid": "0".repeat(40),
        "expected_old_oid": "0".repeat(40),
        "fencing_epoch": 1
    });
    let ubody = serde_json::to_vec(&update_ref_body).unwrap();
    for headers in [
        vec![("Content-Type", "application/json")],
        vec![
            ("Content-Type", "application/json"),
            ("X-Graft-Internal-Token", ""),
        ],
        vec![
            ("Content-Type", "application/json"),
            ("X-Graft-Internal-Token", "wrong-token"),
        ],
    ] {
        let (code, _, _) = http_call(
            addr,
            "POST",
            "/internal/dp/git/update-ref",
            &headers,
            None,
            &ubody,
        )
        .unwrap();
        assert_eq!(
            code, 403,
            "internal dp update-ref must reject with 403 for headers {headers:?}"
        );
    }
    // /internal/cp/* is token-protected for external callers too, while the
    // in-process CP<->DP shared secret keeps hooks working (proven below).
    let (code, _, _) = http_call(
        addr,
        "POST",
        "/internal/cp/authorize",
        &[("Content-Type", "application/json")],
        None,
        br#"{"owner":"org","name":"app","service":"git-upload-pack","actor":"a","view":"default","authorization":""}"#,
    )
    .unwrap();
    assert_eq!(code, 403, "external /internal/cp call must be 403");

    // Legitimate API + Git + hook flows still work through CP<->DP.
    create_repo(addr, &admin, "org", "app");
    let work = scratch.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(&work)
            .args(args)
            .output()
            .expect("spawn git");
        assert!(
            out.status.success(),
            "git {:?} failed: {}{}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "e2e"]);
    run_git(&["config", "user.email", "e2e@example.com"]);
    fs::write(work.join("README.md"), "hello\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "initial"]);
    let push_url = format!("http://{addr}/org/app.git");
    run_git(&["remote", "add", "origin", &push_url]);
    let extra_header = format!("http.extraHeader=Authorization: Bearer {admin}");
    run_git(&["-c", &extra_header, "push", "-u", "origin", "main"]);
    run_git(&["checkout", "-b", "feature"]);
    fs::write(work.join("feature.txt"), "feature\n").unwrap();
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "feature work"]);
    run_git(&["-c", &extra_header, "push", "origin", "feature"]);

    // API read succeeds with the minted token, and the post-receive hook
    // projected a change for the pushed feature branch (proving CP<->DP hook
    // traffic authenticates with the synthesized internal token).
    let (code, repo, _) = api_json(addr, "GET", "/api/v1/repos/org/app", Some(&admin), None);
    assert_eq!(code, 200, "authenticated API read failed: {repo}");
    let (code, changes, _) = api_json(
        addr,
        "GET",
        "/api/v1/repos/org/app/changes",
        Some(&admin),
        None,
    );
    assert_eq!(code, 200, "list changes failed: {changes}");
    let has_feature = changes
        .as_array()
        .is_some_and(|arr| arr.iter().any(|c| c["source_ref"] == "refs/heads/feature"));
    assert!(
        has_feature,
        "post-receive hook must project the pushed feature branch: {changes}"
    );
}
