//! Real-binary E2E for the read-only code-browsing APIs and the embedded
//! single-file Web UI (`graft.chenllm.com` console).
//!
//! Drives the REAL compiled `graftd` daemon in strict auth mode plus REAL
//! `git` against a seeded repository containing a root commit, nested
//! directories, a README, a Rust file and a binary blob.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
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
            "graftd-webui-{prefix}-{}-{}",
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

/// Strict-mode token file with one admin token.
fn write_tokens(dir: &Path, raw_token: &str) -> PathBuf {
    let now = "2026-01-01T00:00:00Z";
    let records = json!([{
        "id": "tok-webui-admin",
        "token_sha256": sha256_hex(raw_token),
        "principal": {"kind": "human", "login": "webui-admin", "role": "admin"},
        "role": "admin",
        "repos": [],
        "status": "active",
        "created_at": now,
    }]);
    let path = dir.join("tokens.json");
    fs::write(&path, serde_json::to_vec_pretty(&records).unwrap()).unwrap();
    path
}

struct Daemon {
    child: Child,
}

impl Daemon {
    fn spawn(addr: SocketAddr, data: &Path, tokens: &Path, log: &Path) -> Self {
        let log_file = fs::File::create(log).expect("create daemon log");
        let mut cmd = Command::new(graftd_bin());
        cmd.args([
            "--role",
            "all-in-one",
            "--listen",
            &addr.to_string(),
            "--data-dir",
            data.to_str().unwrap(),
            "--tokens-file",
            tokens.to_str().unwrap(),
            "--auth-mode",
            "strict",
            "--maintenance-interval",
            "0",
            "--shadow-interval",
            "0",
        ])
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file));
        let child = cmd.spawn().expect("spawn graftd");
        let guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("graftd failed healthz; see {}", log.display());
    }
}

impl Drop for Daemon {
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

fn api(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    value: Option<&Value>,
) -> (u16, Value) {
    let body = value
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let auth = token.map(|t| format!("Bearer {t}"));
    let (code, _, raw) = http_call(
        addr,
        method,
        path,
        &[("Content-Type", "application/json")],
        auth.as_deref(),
        &body,
    )
    .unwrap_or_else(|e| panic!("http call {method} {path}: {e}"));
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw)}));
    (code, parsed)
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn git_cmd(cwd: &Path, args: &[&str]) -> Output {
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

fn kind_str(v: &Value) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(k) = v.as_object().and_then(|o| o.keys().next()) {
        return k.clone();
    }
    String::new()
}

const OWNER: &str = "uiowner";
const REPO: &str = "webdemo";
const TOKEN: &str = "webui-admin-token-0001";

#[test]
fn web_ui_shell_and_browse_e2e() {
    let scratch = ScratchDir::new("full");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let tokens = write_tokens(scratch.path(), TOKEN);
    let log = scratch.path().join("graftd.log");
    let addr = free_addr();
    let _daemon = Daemon::spawn(addr, &data, &tokens, &log);

    // ---- create the repository via the CP API ---------------------------
    let (code, created) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": REPO,
            "default_branch": "main",
            "mode": "primary",
        })),
    );
    assert_eq!(code, 201, "create repo: {created}");

    // ---- seed a real git repository -------------------------------------
    let seed = scratch.path().join("seed");
    fs::create_dir_all(&seed).unwrap();
    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "WebUI E2E"]);
    git_ok(&seed, &["config", "user.email", "webui@localhost"]);

    fs::create_dir_all(seed.join("src/nested")).unwrap();
    fs::write(
        seed.join("README.md"),
        "# WebDemo\n\nA **real** README with [link](https://example.com).\n",
    )
    .unwrap();
    fs::write(
        seed.join("src/main.rs"),
        "fn main() {\n    let greeting = \"hello\";\n    println!(\"{greeting}\");\n}\n",
    )
    .unwrap();
    fs::write(seed.join("src/nested/deep.txt"), "deep nested file\n").unwrap();
    fs::write(seed.join("long.txt"), "0123456789ABCDEFGHIJ".repeat(20)).unwrap();
    // Binary blob with a NUL byte.
    fs::write(
        seed.join("data.bin"),
        [0x89u8, b'P', b'N', b'G', 0x0d, 0x0a, 0x00, 0x01, 0x02, 0xff],
    )
    .unwrap();

    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "initial root commit"]);
    let root_oid = git_ok(&seed, &["rev-parse", "HEAD"]);

    // Second (child) commit so pagination + child diff are exercised.
    fs::write(seed.join("src/lib.rs"), "pub fn answer() -> u32 { 42 }\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "add library module"]);
    let child_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    assert_ne!(root_oid, child_oid);

    let push_url = format!(
        "http://{token}@127.0.0.1:{port}/{owner}/{repo}.git",
        token = TOKEN,
        port = addr.port(),
        owner = OWNER,
        repo = REPO
    );
    let push = git_cmd(&seed, &["push", push_url.as_str(), "main"]);
    assert!(
        push.status.success(),
        "push: {}\n{}",
        String::from_utf8_lossy(&push.stderr),
        String::from_utf8_lossy(&push.stdout)
    );

    // A third commit lives on a feature ref (not main), so the open Change
    // has a genuine non-empty base..head diff while main keeps two commits.
    fs::write(
        seed.join("src/feature.rs"),
        "pub fn feature() -> &'static str { \"on\" }\n",
    )
    .unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "add feature module"]);
    let feature_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let push_feature = git_cmd(
        &seed,
        &["push", push_url.as_str(), "HEAD:refs/heads/feature-demo"],
    );
    assert!(
        push_feature.status.success(),
        "push feature ref: {}",
        String::from_utf8_lossy(&push_feature.stderr)
    );

    // =====================================================================
    // 1. Web UI shell
    // =====================================================================
    let (sc, hdrs, body) = http_call(addr, "GET", "/", &[], None, &[]).expect("GET /");
    assert_eq!(sc, 200, "shell status");
    let ctype = header(&hdrs, "content-type").unwrap_or("");
    assert!(
        ctype.starts_with("text/html") && ctype.contains("charset=utf-8"),
        "content-type={ctype:?}"
    );
    let csp = header(&hdrs, "content-security-policy").expect("CSP header");
    assert!(csp.contains("default-src 'self'"), "CSP: {csp}");
    assert!(csp.contains("frame-ancestors 'none'"), "CSP: {csp}");
    assert!(csp.contains("object-src 'none'"), "CSP: {csp}");
    assert_eq!(header(&hdrs, "x-frame-options"), Some("DENY"));
    assert_eq!(header(&hdrs, "x-content-type-options"), Some("nosniff"));
    assert_eq!(header(&hdrs, "referrer-policy"), Some("no-referrer"));
    assert_eq!(header(&hdrs, "cache-control"), Some("no-cache"));
    let html = String::from_utf8_lossy(&body);
    assert!(html.contains("graft"), "shell brands graft");
    assert!(!html.contains(OWNER), "shell must not leak owner");
    assert!(!html.contains(REPO), "shell must not leak repo");
    assert!(!html.contains(TOKEN), "shell must not leak token");

    // /index.html is the same shell.
    let (sc2, _, body2) = http_call(addr, "GET", "/index.html", &[], None, &[]).unwrap();
    assert_eq!(sc2, 200);
    assert!(String::from_utf8_lossy(&body2).contains("graft"));

    // =====================================================================
    // 2. whoami auth gate
    // =====================================================================
    let (code, headers, _) = http_call(addr, "GET", "/api/v1/auth/whoami", &[], None, &[]).unwrap();
    assert_eq!(code, 401, "whoami unauthenticated must be 401");
    // The SPA boot probe must never advertise Basic (a browser fetch would
    // hang on the credential prompt); it offers the non-interactive Bearer.
    let boot_challenge = header(&headers, "www-authenticate").unwrap_or("");
    assert!(
        boot_challenge.to_ascii_lowercase().contains("bearer"),
        "no-cred whoami should offer Bearer: {boot_challenge:?}"
    );
    assert!(
        !boot_challenge.to_ascii_lowercase().contains("basic"),
        "whoami must not trigger Basic: {boot_challenge:?}"
    );
    // A normal API route still keeps the canonical Basic challenge.
    let (code, headers, _) = http_call(addr, "GET", "/api/v1/repos", &[], None, &[]).unwrap();
    assert_eq!(code, 401);
    assert!(
        header(&headers, "www-authenticate")
            .is_some_and(|v| v.to_ascii_lowercase().contains("basic")),
        "other API 401 should still offer Basic: {headers:?}"
    );
    // A rejected Bearer token must NOT be answered with a Basic challenge:
    // browsers intercept Basic challenges on fetch and hang the SPA sign-in.
    let (code, headers, _) = http_call(
        addr,
        "GET",
        "/api/v1/auth/whoami",
        &[],
        Some("Bearer not-a-valid-token"),
        &[],
    )
    .unwrap();
    assert_eq!(code, 401);
    let challenge = header(&headers, "www-authenticate").unwrap_or("");
    assert!(
        challenge.to_ascii_lowercase().contains("bearer"),
        "bad Bearer should get a Bearer challenge, got {challenge:?}"
    );
    assert!(
        !challenge.to_ascii_lowercase().contains("basic"),
        "bad Bearer must not trigger a Basic prompt: {challenge:?}"
    );

    let (code, me) = api(addr, "GET", "/api/v1/auth/whoami", Some(TOKEN), None);
    assert_eq!(code, 200, "whoami bearer: {me}");
    assert_eq!(me["auth_mode"], "strict");
    assert_eq!(me["role"], "admin");
    assert_eq!(me["login"], "webui-admin");
    assert_eq!(me["authenticated"], true);
    assert!(me["version"].is_string());

    // =====================================================================
    // 3. Tree browsing + validation
    // =====================================================================
    let tree_path = format!("/api/v1/repos/{OWNER}/{REPO}/tree?ref=main");
    let (code, tree) = api(addr, "GET", &tree_path, Some(TOKEN), None);
    assert_eq!(code, 200, "root tree: {tree}");
    let entries = tree["entries"].as_array().expect("entries");
    let names: Vec<&str> = entries.iter().filter_map(|e| e["name"].as_str()).collect();
    assert!(names.contains(&"README.md"), "names={names:?}");
    assert!(names.contains(&"src"), "names={names:?}");
    assert!(names.contains(&"data.bin"), "names={names:?}");
    assert!(names.contains(&"long.txt"), "names={names:?}");
    assert_eq!(tree["resolved_oid"], child_oid);
    // `src` is a tree kind; the wire shape is externally tagged {"tree":{}}.
    let src_entry = entries
        .iter()
        .find(|e| e["name"] == "src")
        .expect("src entry");
    assert_eq!(kind_str(&src_entry["kind"]), "tree");
    let bin_entry = entries.iter().find(|e| e["name"] == "data.bin").unwrap();
    assert_eq!(kind_str(&bin_entry["kind"]), "blob");

    // Subdirectory.
    let (code, sub) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/tree?ref=main&path=src"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "subdir tree: {sub}");
    let sub_names: Vec<String> = sub["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str().map(str::to_string))
        .collect();
    assert!(sub_names.contains(&"main.rs".to_string()), "{sub_names:?}");
    assert!(sub_names.contains(&"nested".to_string()), "{sub_names:?}");

    // Traversal rejected.
    let (code, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/tree?ref=main&path=../"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 400, "traversal path must be 400");

    // Option-injection ref rejected.
    let (code, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/tree?ref=-evil"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 400, "dash ref must be 400");

    // Unknown ref -> 404.
    let (code, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/tree?ref=does-not-exist"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 404, "missing ref must be 404");

    // Missing path -> 404.
    let (code, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/tree?ref=main&path=nope/missing"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 404, "missing path must be 404");

    // Missing repo -> 404.
    let (code, _) = api(
        addr,
        "GET",
        "/api/v1/repos/uiowner/no-such-repo/tree",
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 404);

    // =====================================================================
    // 4. Blob preview: text, binary, truncation, traversal
    // =====================================================================
    let (code, blob) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/blob?ref=main&path=README.md"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "text blob: {blob}");
    assert_eq!(blob["payload"]["kind"], "text");
    let readme_text = blob["payload"]["text"].as_str().unwrap();
    assert!(
        readme_text.contains("WebDemo"),
        "readme text: {readme_text}"
    );
    assert!(readme_text.contains("example.com"));

    let (code, bin) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/blob?ref=main&path=data.bin"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "binary blob: {bin}");
    assert_eq!(bin["payload"]["kind"], "binary", "bin payload: {bin}");

    // Truncation cap via explicit max_bytes.
    let (code, trunc) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/blob?ref=main&path=long.txt&max_bytes=8"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "trunc blob: {trunc}");
    assert_eq!(trunc["payload"]["kind"], "text");
    let text = trunc["payload"]["text"].as_str().unwrap();
    assert!(text.len() <= 8, "text should be capped, got {text:?}");
    assert_eq!(trunc["payload"]["truncated_at"], 8);

    // Missing path query -> 400.
    let (code, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/blob?ref=main"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 400);

    // Traversal rejected.
    let (code, _) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/blob?ref=main&path=../../etc/passwd"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 400, "blob traversal must be 400");

    // =====================================================================
    // 5. Commit pagination
    // =====================================================================
    let (code, page1) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/commits?ref=main&limit=1&skip=0"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "commits page1: {page1}");
    let c1 = page1["commits"].as_array().unwrap();
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0]["oid"], child_oid);
    assert_eq!(page1["next_skip"], 1);

    let (code, page2) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/commits?ref=main&limit=1&skip=1"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "commits page2: {page2}");
    let c2 = page2["commits"].as_array().unwrap();
    assert_eq!(c2.len(), 1);
    assert_eq!(c2[0]["oid"], root_oid);
    assert!(page2["next_skip"].is_null(), "no third page: {page2}");

    // =====================================================================
    // 6. Commit diffs (root + child)
    // =====================================================================
    let (code, root_diff) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/commits/{root_oid}/diff"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "root commit diff: {root_diff}");
    let rd = root_diff["diff"].as_str().unwrap();
    assert!(rd.contains("diff --git "), "root diff header:\n{rd}");
    assert!(rd.contains("README.md"), "root diff touches README");
    assert!(root_diff["files_changed"].as_u64().unwrap() >= 4);

    let (code, child_diff) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/commits/{child_oid}/diff"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "child commit diff: {child_diff}");
    let cd = child_diff["diff"].as_str().unwrap();
    assert!(
        cd.contains("src/lib.rs"),
        "child diff touches lib.rs:\n{cd}"
    );
    assert!(cd.contains("pub fn answer"));

    // =====================================================================
    // 7. Open Change + change diff and /pulls alias
    // =====================================================================
    let (code, change) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes"),
        Some(TOKEN),
        Some(&json!({
            "title": "Browse demo feature change",
            "target_branch": "main",
            "base_oid": child_oid,
            "head_oid": feature_oid,
            "state": "open",
        })),
    );
    assert_eq!(code, 201, "create change: {change}");
    let num = change["number"].as_i64().expect("change number");
    assert!(num > 0);

    let (code, cdiff) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/diff"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "change diff: {cdiff}");
    let d = cdiff["diff"].as_str().unwrap();
    assert!(d.contains("src/feature.rs"), "change diff:\n{d}");

    let (code, pdiff) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/pulls/{num}/diff"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "pulls alias diff: {pdiff}");
    assert!(pdiff["diff"].as_str().unwrap().contains("src/feature.rs"));

    // =====================================================================
    // 8. Smart HTTP git clone still works (no route hijack)
    // =====================================================================
    let clone_dir = scratch.path().join("clone");
    let clone = Command::new("git")
        .args(["clone", push_url.as_str(), clone_dir.to_str().unwrap()])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .output()
        .expect("run git clone");
    assert!(
        clone.status.success(),
        "smart-http clone failed: {}",
        String::from_utf8_lossy(&clone.stderr)
    );
    assert!(clone_dir.join("README.md").is_file());
    assert!(clone_dir.join("src/main.rs").is_file());
    assert!(clone_dir.join("data.bin").is_file());
    let readme = fs::read_to_string(clone_dir.join("README.md")).unwrap();
    assert!(readme.contains("WebDemo") && readme.contains("example.com"));

    // Health remains green.
    let (code, _, _) = http_call(addr, "GET", "/healthz", &[], None, &[]).unwrap();
    assert_eq!(code, 200);
}
