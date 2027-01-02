//! Real-binary E2E for the read-only code-browsing APIs and the embedded
//! single-file Web UI (`graft.chenllm.com` console).
//!
//! Drives the REAL compiled `graftd` daemon in strict auth mode plus REAL
//! `git` against a seeded repository containing a root commit, nested
//! directories, a README, a Rust file and a binary blob.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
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

/// Strict-mode token file with admin, maintainer and read tokens.
fn write_tokens(
    dir: &Path,
    admin_token: &str,
    maintainer_token: &str,
    read_token: &str,
) -> PathBuf {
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
    let records = json!([
        record("tok-webui-admin", admin_token, "webui-admin", "admin"),
        record(
            "tok-webui-maintainer",
            maintainer_token,
            "webui-maintainer",
            "maintainer"
        ),
        record("tok-webui-read", read_token, "webui-read", "read"),
    ]);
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

fn assert_html_scripts_valid_with_node(html: &str, scratch: &Path) {
    let lower = html.to_ascii_lowercase();
    let mut cursor = 0usize;
    let mut count = 0usize;
    while let Some(rel_start) = lower[cursor..].find("<script") {
        let tag_start = cursor + rel_start;
        let after_name = tag_start + "<script".len();
        if let Some(next_ch) = html[after_name..].chars().next()
            && !next_ch.is_ascii_whitespace()
            && next_ch != '>'
        {
            cursor = after_name;
            continue;
        }
        let open_end = html[after_name..]
            .find('>')
            .map(|i| after_name + i + 1)
            .expect("unterminated <script> opening tag");
        let close_start = lower[open_end..]
            .find("</script")
            .map(|i| open_end + i)
            .expect("unterminated <script> block");
        let close_end = html[close_start..]
            .find('>')
            .map(|i| close_start + i + 1)
            .expect("unterminated </script> closing tag");
        let body = &html[open_end..close_start];
        let js_path = scratch.join(format!("web_ui_script_{count}.js"));
        fs::write(&js_path, body).expect("write extracted script");
        let out = Command::new("node")
            .args(["--check", js_path.to_str().expect("utf8 script path")])
            .output()
            .expect("run node --check");
        assert!(
            out.status.success(),
            "node --check failed on script #{count}:\n{}\n{}",
            String::from_utf8_lossy(&out.stderr),
            String::from_utf8_lossy(&out.stdout)
        );
        count += 1;
        cursor = close_end;
    }
    assert!(count > 0, "served HTML must contain at least one <script>");
}

fn clone_and_commit_file(src: &Path, dst: &Path, file: &str, content: &str, msg: &str) -> String {
    let clone = Command::new("git")
        .args(["clone", src.to_str().unwrap(), dst.to_str().unwrap()])
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .output()
        .expect("run git clone");
    assert!(
        clone.status.success(),
        "clone {}: {}",
        src.display(),
        String::from_utf8_lossy(&clone.stderr)
    );
    git_ok(dst, &["config", "user.name", "WebUI E2E"]);
    git_ok(dst, &["config", "user.email", "webui@localhost"]);
    fs::write(dst.join(file), content).expect("write commit file");
    git_ok(dst, &["add", file]);
    git_ok(dst, &["commit", "-m", msg]);
    git_ok(dst, &["rev-parse", "HEAD"])
}

const OWNER: &str = "uiowner";
const REPO: &str = "webdemo";
const TOKEN: &str = "webui-admin-token-0001";
const MAINTAINER_TOKEN: &str = "webui-maintainer-token-0002";
const READ_TOKEN: &str = "webui-read-token-0003";

#[test]
fn web_ui_shell_and_browse_e2e() {
    let scratch = ScratchDir::new("full");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let tokens = write_tokens(scratch.path(), TOKEN, MAINTAINER_TOKEN, READ_TOKEN);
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

    // New console hooks: repository creation + change approval UI.
    assert!(
        html.contains("new-repo") && html.contains("openCreateRepoModal"),
        "shell must contain the new-repository creation hook"
    );
    assert!(
        html.contains("approve-change") && html.contains("openApproveChangeModal"),
        "shell must contain the change approval hook"
    );
    assert!(
        html.contains("renderApprovals"),
        "shell must render the approvals list"
    );
    // Wire-contract parity guards: radar must inspect flattened merge_conflict/mechanical_only,
    // train execute must read landed_numbers, and peer panel must surface staged_oid.
    assert!(
        html.contains("p.merge_conflict") && html.contains("p.mechanical_only"),
        "web_ui.html radar must read flattened merge_conflict/mechanical_only fields"
    );
    assert!(
        !html.contains("kindOf(p.conflict)"),
        "web_ui.html must not read non-existent p.conflict"
    );
    assert!(
        html.contains("eresp.landed_numbers") && !html.contains("eresp.landed_count"),
        "web_ui.html train execute must read landed_numbers, not non-existent landed_count"
    );
    assert!(
        html.contains("p.staged_oid"),
        "web_ui.html peer panel must surface staged_oid"
    );
    // Track G-UI parity guards: review/comment/land-mode/PATCH/read-only controls,
    // promoted Radar & Train view with extended fields, parallel browse, and filtered SSE.
    for needle in [
        "submit-review",
        "submit-comment",
        "open-inline-comment",
        "landModeSelect",
        "ff_only",
        "patch-change",
        "isShadowReadOnly",
        "renderRadarTrain",
        "dangling_deletions",
        "budget_alerts",
        "auto_resolved_paths",
        "conflict_paths",
        "classifyEventTargets",
    ] {
        assert!(
            html.contains(needle),
            "web_ui.html must include Track G-UI symbol {needle:?}"
        );
    }

    // Track B (CAP-16) AI-native intelligence UI guards: speculative batch
    // planner, zero-checkout ODB scan, and bundle/shadow readiness surface.
    for needle in [
        "plan-batch",
        "bisect-batch",
        "run-scan",
        "scan-delta",
        "renderScanReport",
        "loadPlanner",
        "renderReadiness",
        "train/plan",
        "train/bisect",
        "/scan",
        "full_tree",
        "skip_binary",
        "scan_raw",
        "batch_digest",
        "drift_verdict",
        "final_tree_oid",
        "split_index",
        "duration_ms",
        "bundle_access",
        "AuthenticatedOnly",
        "PublicRead",
        "esc(f.path",
        "esc(f.rule_id",
        "esc(snippet)",
    ] {
        assert!(
            html.contains(needle),
            "web_ui.html must include Track B symbol {needle:?}"
        );
    }
    assert!(
        !html.contains("github_webhook_secret"),
        "web_ui.html must never reference github_webhook_secret"
    );

    // Wave 9 CAP-19 batch execute, Ops closed-loop controls, and mobile >=44px target guards.
    for needle in [
        "planMaterialize",
        "speculative_commit_oid",
        "execBatchBtn",
        "execute-batch",
        "train/plan/execute",
        "landed_changes",
        "released_leases",
        "new_base_oid",
        "run-maintain",
        "/maintenance",
        "packs_before",
        "ref_tables_before",
        "closed_changes_pruned",
        "sync-shadow",
        "shadow/sync",
        "toggle-bundle-access",
        "\"authenticated\"",
        "acquireLeaseForm",
        "leaseScopeKind",
        "leaseScopeValue",
        "leaseTtlSeconds",
        "claim-lease",
    ] {
        assert!(
            html.contains(needle),
            "web_ui.html must include Wave 9 Ops symbol {needle:?}"
        );
    }
    // Wave 12 017: maintainer-gated Heal Diverged Peer action & persisted policy summary.
    for needle in [
        "data-act=\"heal-peer\"",
        "id=\"healPeerBtn\"",
        "id=\"peerHealResult\"",
        "/peer/heal",
        "merged_commit_oid",
        "conflict_paths",
        "Scan exclude globs",
        "Required checks",
        "Closed retention",
        "scan_exclude_globs",
        "required_checks",
        "closed_change_retention_seconds",
    ] {
        assert!(
            html.contains(needle),
            "web_ui.html must include Wave 12 Ops symbol {needle:?}"
        );
    }
    // Wave 13 021: fleet train status bar, hotspot paths, Maintain + Bundle & BundleRefreshOutcome.
    for needle in [
        "/api/v1/fleet/train",
        "Train queue",
        "Diverged peers",
        "total_clean",
        "total_blocked",
        "diverged_peers",
        "Hotspot paths",
        "cfg.hotspot_paths",
        "data-act=\"run-maintain-bundle\"",
        "id=\"runMaintainBundleBtn\"",
        "Maintain + Bundle",
        "refresh_bundle",
        "formatBundleOutcome",
        "skipped_budget",
        "not_requested",
        "refreshed",
        "reclaimed_files",
        "reclaimed_bytes",
        "limit_bytes",
        "repo_bytes",
    ] {
        assert!(
            html.contains(needle),
            "web_ui.html must include Wave 13 021 symbol {needle:?}"
        );
    }
    assert_html_scripts_valid_with_node(&html, scratch.path());
    let mobile_block = html
        .split("@media (max-width:720px){")
        .nth(1)
        .expect("mobile @media (max-width:720px) CSS block");
    let mobile_body = mobile_block
        .split("\n}")
        .next()
        .expect("mobile CSS block end");
    assert!(
        mobile_body.contains(".btn,.btn-sm") && mobile_body.contains("min-height:44px"),
        "mobile @media (max-width:720px) must enforce >=44px .btn/.btn-sm touch targets"
    );

    // /index.html is the same shell.
    let (sc2, _, body2) = http_call(addr, "GET", "/index.html", &[], None, &[]).unwrap();
    assert_eq!(sc2, 200);
    assert!(String::from_utf8_lossy(&body2).contains("graft"));

    // HEAD / must mirror GET headers exactly but carry an empty body.
    let get_clen: usize = header(&hdrs, "content-length")
        .expect("GET content-length")
        .parse()
        .expect("GET content-length number");
    assert_eq!(get_clen, body.len(), "GET content-length matches body");
    let (hsc, hhdrs, hbody) = http_call(addr, "HEAD", "/", &[], None, &[]).expect("HEAD /");
    assert_eq!(hsc, 200, "HEAD / status");
    assert!(hbody.is_empty(), "HEAD / body must be empty");
    assert_eq!(
        header(&hhdrs, "content-type"),
        header(&hdrs, "content-type"),
        "HEAD/GET content-type match"
    );
    assert_eq!(
        header(&hhdrs, "cache-control"),
        Some("no-cache"),
        "HEAD cache-control"
    );
    assert_eq!(
        header(&hhdrs, "x-content-type-options"),
        Some("nosniff"),
        "HEAD nosniff"
    );
    assert_eq!(header(&hhdrs, "x-frame-options"), Some("DENY"));
    assert_eq!(header(&hhdrs, "referrer-policy"), Some("no-referrer"));
    let hcsp = header(&hhdrs, "content-security-policy").expect("HEAD CSP");
    assert!(hcsp.contains("default-src 'self'"), "HEAD CSP: {hcsp}");
    assert_eq!(
        header(&hhdrs, "content-security-policy"),
        header(&hdrs, "content-security-policy"),
        "HEAD/GET CSP match"
    );
    let head_clen: usize = header(&hhdrs, "content-length")
        .expect("HEAD content-length")
        .parse()
        .expect("HEAD content-length number");
    assert!(head_clen > 0, "HEAD content-length > 0");
    assert_eq!(
        head_clen, get_clen,
        "HEAD content-length equals GET entity length"
    );

    // HEAD /index.html behaves the same.
    let (h2sc, h2hdrs, h2body) =
        http_call(addr, "HEAD", "/index.html", &[], None, &[]).expect("HEAD /index.html");
    assert_eq!(h2sc, 200);
    assert!(h2body.is_empty());
    assert_eq!(header(&h2hdrs, "x-frame-options"), Some("DENY"));
    assert!(header(&h2hdrs, "content-security-policy").is_some());
    assert!(header(&h2hdrs, "content-length").is_some_and(|v| v.parse::<usize>().unwrap_or(0) > 0));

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
    // 7b. Strict RBAC round-trip: repo creation + change approvals
    // =====================================================================
    let create_repo_body = json!({
        "owner": OWNER,
        "name": "maint-repo",
        "default_branch": "main",
        "mode": "primary",
    });

    // Read role may not create repositories.
    let (code, denied) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(READ_TOKEN),
        Some(&create_repo_body),
    );
    assert_eq!(code, 403, "read must not create repos: {denied}");

    // Maintainer may create repositories (>= Write).
    let (code, created_maint) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(MAINTAINER_TOKEN),
        Some(&create_repo_body),
    );
    assert_eq!(code, 201, "maintainer create repo: {created_maint}");
    assert_eq!(created_maint["owner"], OWNER);
    assert_eq!(created_maint["name"], "maint-repo");
    let (code, fetched) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/maint-repo"),
        Some(MAINTAINER_TOKEN),
        None,
    );
    assert_eq!(code, 200, "maintainer GET created repo: {fetched}");

    // A shadow_read_only repository with an upstream URL is the modal's valid
    // shadow payload and round-trips (the modal blocks an empty upstream inline
    // before sending).
    let (code, shadow) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": "shadow-demo",
            "mode": "shadow_read_only",
            "upstream_url": "https://example.invalid/org/shadow-demo.git",
        })),
    );
    assert_eq!(code, 201, "shadow repo with upstream: {shadow}");
    assert_eq!(shadow["mode"], "shadow_read_only");

    let approval_path = format!("/api/v1/repos/{OWNER}/{REPO}/approvals");
    let approval_body = json!({
        "ref": "refs/heads/feature-demo",
        "head_oid": feature_oid,
        "reason": "e2e maintainer approval",
        "ttl_secs": 600,
    });

    // Read role may not issue approvals.
    let (code, denied_appr) = api(
        addr,
        "POST",
        &approval_path,
        Some(READ_TOKEN),
        Some(&approval_body),
    );
    assert_eq!(code, 403, "read must not approve: {denied_appr}");

    // Maintainer approval round-trips (201 + one-time raw token).
    let (code, appr) = api(
        addr,
        "POST",
        &approval_path,
        Some(MAINTAINER_TOKEN),
        Some(&approval_body),
    );
    assert_eq!(code, 201, "maintainer approval: {appr}");
    assert!(appr["id"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(appr["token"].as_str().is_some_and(|s| s.len() > 16));
    assert_eq!(appr["head_oid"], feature_oid);
    assert_eq!(appr["ref"], "refs/heads/feature-demo");

    // Admin approval also succeeds.
    let (code, admin_appr) = api(
        addr,
        "POST",
        &approval_path,
        Some(TOKEN),
        Some(&json!({
            "ref": "refs/heads/feature-demo",
            "head_oid": feature_oid,
            "reason": "e2e admin approval",
        })),
    );
    assert!(
        matches!(code, 200 | 201),
        "admin approval should be 200/201, got {code}: {admin_appr}"
    );

    // Invalid approval bodies are rejected with 400.
    let (code, _) = api(
        addr,
        "POST",
        &approval_path,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"ref": "refs/heads/x"})),
    );
    assert_eq!(code, 400, "missing head_oid must be 400");
    let (code, _) = api(
        addr,
        "POST",
        &approval_path,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"ref": "refs/heads/x", "head_oid": "nope"})),
    );
    assert_eq!(code, 400, "bad head_oid must be 400");

    // The change detail now carries the approval ledger.
    let (code, detail) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200, "change detail with approvals: {detail}");
    let approvals = detail["approvals"].as_array().expect("approvals array");
    assert!(
        approvals
            .iter()
            .any(|a| a["head_oid"] == feature_oid && a["issued_by"]["login"] == "webui-maintainer"),
        "expected maintainer approval in detail: {approvals:#?}"
    );

    // =====================================================================
    // 7c. Change Detail review, comments, PATCH lifecycle, radar/train, land
    // =====================================================================
    let (code, rev) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/reviews"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "event": "approve",
            "body": "LGTM from e2e",
            "commit_id": feature_oid,
        })),
    );
    assert_eq!(code, 201, "create review: {rev}");
    assert_eq!(rev["state"], "approved");

    let (code, revs) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/reviews"),
        Some(READ_TOKEN),
        None,
    );
    assert_eq!(code, 200, "list reviews: {revs}");
    assert_eq!(revs.as_array().expect("reviews array").len(), 1);

    let (code, conv_cm) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/comments"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({"body": "Conversation note"})),
    );
    assert_eq!(code, 201, "create conversation comment: {conv_cm}");
    let conv_id = conv_cm["id"].as_str().expect("comment id").to_string();

    let (code, line_cm) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/comments"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "body": "Inline diff note",
            "path": "src/feature.rs",
            "line": 1,
            "commit_id": feature_oid,
        })),
    );
    assert_eq!(code, 201, "create inline comment: {line_cm}");
    assert_eq!(line_cm["path"], "src/feature.rs");
    assert_eq!(line_cm["line"], 1);

    let (code, comments) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/comments"),
        Some(READ_TOKEN),
        None,
    );
    assert_eq!(code, 200, "list comments: {comments}");
    assert_eq!(comments.as_array().expect("comments array").len(), 2);

    let (code, del_cm) = api(
        addr,
        "DELETE",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/comments/{conv_id}"),
        Some(MAINTAINER_TOKEN),
        None,
    );
    assert_eq!(code, 200, "delete comment: {del_cm}");

    // Draft toggle + close/reopen lifecycle via PATCH.
    let (code, patched_draft) = api(
        addr,
        "PATCH",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({"draft": true})),
    );
    assert_eq!(code, 200, "patch draft=true: {patched_draft}");
    assert_eq!(patched_draft["draft"], true);

    let (code, patched_closed) = api(
        addr,
        "PATCH",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({"state": "closed", "draft": false})),
    );
    assert_eq!(code, 200, "patch closed: {patched_closed}");
    assert_eq!(patched_closed["state"], "closed");

    let (code, patched_reopen) = api(
        addr,
        "PATCH",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({"state": "open"})),
    );
    assert_eq!(code, 200, "patch reopen: {patched_reopen}");
    assert_eq!(patched_reopen["state"], "open");

    // Radar and Train endpoints expose active change cleanly.
    let (code, radar) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/radar"),
        Some(READ_TOKEN),
        None,
    );
    assert_eq!(code, 200, "radar: {radar}");
    assert!(
        radar["active_changes"].as_i64().unwrap_or(0) >= 1,
        "expected >= 1 active change in radar: {radar}"
    );

    let (code, train) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/train"),
        Some(READ_TOKEN),
        None,
    );
    assert_eq!(code, 200, "train: {train}");
    assert!(train["entries"].is_array());

    // =====================================================================
    // 7d. CAP-12/13/14 contracts exposed by the Web UI: batch plan + bisect,
    //     main drift verdict, zero-checkout ODB scan, bundle/shadow readiness.
    // =====================================================================
    // Second clean open change on a disjoint path so batch planning includes 2.
    git_ok(
        &seed,
        &["checkout", "-b", "feature-second", child_oid.as_str()],
    );
    fs::write(seed.join("src/second.rs"), "pub fn second() -> u32 { 7 }\n").unwrap();
    git_ok(&seed, &["add", "src/second.rs"]);
    git_ok(&seed, &["commit", "-m", "add second module"]);
    let second_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let push_second = git_cmd(
        &seed,
        &["push", push_url.as_str(), "HEAD:refs/heads/feature-second"],
    );
    assert!(
        push_second.status.success(),
        "push second ref: {}",
        String::from_utf8_lossy(&push_second.stderr)
    );
    let (code, second_change) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes"),
        Some(TOKEN),
        Some(&json!({
            "title": "Add second module",
            "target_branch": "main",
            "base_oid": child_oid,
            "head_oid": second_oid,
            "state": "open",
        })),
    );
    assert_eq!(code, 201, "create second change: {second_change}");
    let num2 = second_change["number"]
        .as_i64()
        .expect("second change number");
    assert_ne!(num, num2);

    // POST /train/plan: deterministic digest, both clean changes included,
    // unchanged drift verdict when previous_base_oid equals the current base.
    let (code, plan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/train/plan"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "changes": [num, num2],
            "materialize": false,
            "previous_base_oid": child_oid,
        })),
    );
    assert_eq!(code, 200, "train plan: {plan}");
    assert_eq!(plan["base_oid"], child_oid);
    assert_eq!(
        plan["included"].as_array().map_or(0, Vec::len),
        2,
        "plan included: {plan}"
    );
    assert_eq!(plan["excluded"].as_array().map_or(0, Vec::len), 0);
    assert_eq!(
        plan["batch_digest"].as_str().map_or(0, str::len),
        64,
        "batch_digest: {plan}"
    );
    assert!(
        plan["final_tree_oid"]
            .as_str()
            .is_some_and(|s| s.len() == 40),
        "final_tree_oid: {plan}"
    );
    assert!(
        plan["speculative_commit_oid"]
            .as_str()
            .unwrap_or("")
            .is_empty(),
        "materialize=false must not mint a speculative commit: {plan}"
    );
    assert_eq!(plan["drift_verdict"]["kind"], "unchanged", "drift: {plan}");

    // Drift from an older main tip touching only src/lib.rs is disjoint_clean.
    let (code, drift_plan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/train/plan"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "changes": [num, num2],
            "materialize": false,
            "previous_base_oid": root_oid,
        })),
    );
    assert_eq!(code, 200, "drift plan: {drift_plan}");
    assert_eq!(
        drift_plan["drift_verdict"]["kind"], "disjoint_clean",
        "drift: {drift_plan}"
    );
    // Malformed previous_base_oid is fail-closed unverifiable.
    let (code, bad_drift) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/train/plan"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "changes": [num],
            "materialize": false,
            "previous_base_oid": "not-a-commit",
        })),
    );
    assert_eq!(code, 200, "unverifiable drift plan: {bad_drift}");
    assert_eq!(
        bad_drift["drift_verdict"]["kind"], "unverifiable",
        "drift: {bad_drift}"
    );
    assert!(
        bad_drift["drift_verdict"]["reason"]
            .as_str()
            .is_some_and(|s| !s.is_empty())
    );

    // Draft candidates are excluded with an exact reason.
    let (code, drafted) = api(
        addr,
        "PATCH",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num2}"),
        Some(TOKEN),
        Some(&json!({"draft": true})),
    );
    assert_eq!(code, 200, "draft second change: {drafted}");
    let (code, draft_plan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/train/plan"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "changes": [num, num2],
            "materialize": false,
        })),
    );
    assert_eq!(code, 200, "draft plan: {draft_plan}");
    assert_eq!(
        draft_plan["included"].as_array().map_or(0, Vec::len),
        1,
        "draft plan: {draft_plan}"
    );
    let excluded = draft_plan["excluded"].as_array().expect("excluded");
    assert_eq!(excluded.len(), 1);
    assert_eq!(excluded[0]["change_number"], num2);
    assert_eq!(excluded[0]["reason"], "draft");
    let (code, undrafted) = api(
        addr,
        "PATCH",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num2}"),
        Some(TOKEN),
        Some(&json!({"draft": false})),
    );
    assert_eq!(code, 200, "undraft second change: {undrafted}");

    // POST /train/bisect: splits >=2 changes into Left/Right half plans.
    let (code, bisect) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/train/bisect"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "changes": [num, num2],
            "materialize": false,
        })),
    );
    assert_eq!(code, 200, "train bisect: {bisect}");
    assert_eq!(bisect["split_index"], 1, "bisect: {bisect}");
    assert_eq!(bisect["input_changes"], json!([num, num2]));
    assert_eq!(bisect["left"]["included"].as_array().map_or(0, Vec::len), 1);
    assert_eq!(
        bisect["right"]["included"].as_array().map_or(0, Vec::len),
        1
    );
    for side in ["left", "right"] {
        assert!(
            bisect[side]["final_tree_oid"]
                .as_str()
                .is_some_and(|s| s.len() == 40),
            "bisect {side} tree: {bisect}"
        );
        assert!(
            bisect[side]["batch_digest"]
                .as_str()
                .is_some_and(|s| s.len() == 64),
            "bisect {side} digest: {bisect}"
        );
    }
    let (code, _) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/train/bisect"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({"changes": [num], "materialize": false})),
    );
    assert_eq!(code, 400, "bisect requires >=2 distinct changes");

    // POST /scan: zero-checkout bare-ODB full-tree + delta scans (Read role).
    let (code, full_scan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/scan"),
        Some(READ_TOKEN),
        Some(&json!({
            "scope": {"kind": "full_tree", "rev": "HEAD"},
            "binary_mode": {"kind": "scan_raw"},
        })),
    );
    assert_eq!(code, 200, "full scan: {full_scan}");
    assert_eq!(
        full_scan["outcome"]["kind"], "clean",
        "full scan outcome: {full_scan}"
    );
    assert_eq!(full_scan["repo"], format!("{OWNER}/{REPO}"));
    assert!(full_scan["rev_oid"].as_str().is_some_and(|s| s.len() == 40));
    assert!(
        full_scan["total_entries"].as_u64().unwrap_or(0) >= 5,
        "entries: {full_scan}"
    );
    assert!(
        full_scan["unique_blobs"].as_u64().unwrap_or(0) >= 4,
        "blobs: {full_scan}"
    );
    assert!(
        full_scan["duration_ms"].is_u64(),
        "duration_ms: {full_scan}"
    );
    assert!(
        full_scan["findings"].as_array().is_none_or(Vec::is_empty),
        "clean scan must have no findings: {full_scan}"
    );

    let (code, skip_scan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/scan"),
        Some(READ_TOKEN),
        Some(&json!({
            "scope": {"kind": "full_tree", "rev": "main"},
            "binary_mode": {"kind": "skip_binary"},
        })),
    );
    assert_eq!(code, 200, "skip-binary scan: {skip_scan}");
    assert_eq!(skip_scan["outcome"]["kind"], "clean");
    assert!(
        skip_scan["binary_blobs"].as_u64().unwrap_or(0) >= 1,
        "binary_blobs: {skip_scan}"
    );

    let (code, delta_scan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/scan"),
        Some(READ_TOKEN),
        Some(&json!({
            "scope": {"kind": "delta", "base": child_oid, "head": feature_oid},
        })),
    );
    assert_eq!(code, 200, "delta scan: {delta_scan}");
    assert_eq!(delta_scan["outcome"]["kind"], "clean");
    assert_eq!(delta_scan["merge_base_oid"], child_oid);
    assert!(delta_scan["total_entries"].as_u64().unwrap_or(0) >= 1);

    // Findings scan on an isolated repo whose policy overlay adds a custom rule.
    let (code, scan_repo) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": "scan-demo",
            "default_branch": "main",
            "mode": "primary",
        })),
    );
    assert_eq!(code, 201, "create scan-demo: {scan_repo}");
    let scan_seed = scratch.path().join("scan-seed");
    fs::create_dir_all(scan_seed.join(".graft")).unwrap();
    fs::create_dir_all(scan_seed.join("notes")).unwrap();
    fs::write(
        scan_seed.join(".graft/policy.json"),
        r#"{"custom_rules":[{"id":"e2e-demo-rule","pattern":"GRAFT-SECRET-[0-9]+","description":"e2e scan rule"}]}"#,
    )
    .unwrap();
    fs::write(
        scan_seed.join("notes/secret.txt"),
        "token GRAFT-SECRET-9001\n",
    )
    .unwrap();
    fs::write(
        scan_seed.join("asset.bin"),
        [0x89u8, b'P', b'N', b'G', 0x00, 0x01, 0xff],
    )
    .unwrap();
    git_ok(&scan_seed, &["init", "-b", "main"]);
    git_ok(&scan_seed, &["config", "user.name", "WebUI E2E"]);
    git_ok(&scan_seed, &["config", "user.email", "webui@localhost"]);
    git_ok(&scan_seed, &["add", "."]);
    git_ok(&scan_seed, &["commit", "-m", "seed scan fixtures"]);
    let scan_push_url = format!(
        "http://{TOKEN}@127.0.0.1:{}/{OWNER}/scan-demo.git",
        addr.port()
    );
    let push_scan = git_cmd(&scan_seed, &["push", scan_push_url.as_str(), "main"]);
    assert!(
        push_scan.status.success(),
        "push scan-demo: {}",
        String::from_utf8_lossy(&push_scan.stderr)
    );
    let (code, findings_scan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/scan-demo/scan"),
        Some(READ_TOKEN),
        Some(&json!({
            "scope": {"kind": "full_tree", "rev": "HEAD"},
            "binary_mode": {"kind": "scan_raw"},
        })),
    );
    assert_eq!(code, 200, "findings scan: {findings_scan}");
    assert_eq!(
        findings_scan["outcome"]["kind"], "findings",
        "findings scan: {findings_scan}"
    );
    let findings = findings_scan["findings"]
        .as_array()
        .expect("findings array");
    assert!(
        findings.iter().any(|f| {
            f["path"] == "notes/secret.txt"
                && f["rule_id"] == "e2e-demo-rule"
                && f["code"] == "custom_rule"
                && f["blob_oid"].as_str().is_some_and(|s| s.len() == 40)
        }),
        "findings: {findings_scan}"
    );

    // Bundle-URI & shadow readiness config: public access round-trips and the
    // inbound webhook secret is always redacted from API responses.
    let shadow_cfg_path = format!("/api/v1/repos/{OWNER}/shadow-demo");
    let (code, patched_cfg) = api(
        addr,
        "PATCH",
        &shadow_cfg_path,
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "bundle_uri": "https://cdn.example.com/bundles/shadow-demo",
            "bundle_access": {"kind": "public_read"},
            "github_webhook_secret": "e2e-webhook-secret-value",
        })),
    );
    assert_eq!(code, 200, "patch shadow config: {patched_cfg}");
    assert_eq!(patched_cfg["bundle_access"]["kind"], "public_read");
    assert_eq!(
        patched_cfg["bundle_uri"],
        "https://cdn.example.com/bundles/shadow-demo"
    );
    assert_eq!(patched_cfg["mode"], "shadow_read_only");
    assert!(
        patched_cfg.get("github_webhook_secret").is_none(),
        "webhook secret must be redacted: {patched_cfg}"
    );
    assert!(!patched_cfg.to_string().contains("e2e-webhook-secret-value"));
    let (code, fetched_cfg) = api(addr, "GET", &shadow_cfg_path, Some(MAINTAINER_TOKEN), None);
    assert_eq!(code, 200, "get shadow config: {fetched_cfg}");
    assert_eq!(fetched_cfg["bundle_access"]["kind"], "public_read");
    assert!(
        fetched_cfg.get("github_webhook_secret").is_none(),
        "webhook secret must be redacted: {fetched_cfg}"
    );
    assert!(!fetched_cfg.to_string().contains("e2e-webhook-secret-value"));

    // Land with explicit LandMode (`merge`).
    let (code, landed) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes/{num}/land"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({"mode": "merge"})),
    );
    assert_eq!(code, 200, "land change with mode=merge: {landed}");
    assert_eq!(landed["state"], "merged");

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

    // =====================================================================
    // 9. Transport optimizations: ETag 304, gzip, Keep-Alive, immutable
    //    SHA cache headers, and compact/paginated changes listing.
    // =====================================================================
    let (sc_etag, hdrs_etag, raw_html) = http_call(addr, "GET", "/", &[], None, &[]).unwrap();
    assert_eq!(sc_etag, 200);
    let etag = header(&hdrs_etag, "etag")
        .expect("GET / must emit strong ETag")
        .to_string();
    assert!(etag.starts_with("\"graft-ui-"), "unexpected etag: {etag}");

    // Matching If-None-Match yields 304 Not Modified with empty body.
    let (sc_304, _, body_304) = http_call(
        addr,
        "GET",
        "/",
        &[("If-None-Match", etag.as_str())],
        None,
        &[],
    )
    .unwrap();
    assert_eq!(sc_304, 304, "ETag match must yield 304");
    assert!(body_304.is_empty(), "304 body must be empty");

    // Accept-Encoding: gzip serves pre-compressed shell (< 40% of raw size).
    let (sc_gz, hdrs_gz, gz_body) =
        http_call(addr, "GET", "/", &[("Accept-Encoding", "gzip")], None, &[]).unwrap();
    assert_eq!(sc_gz, 200);
    assert_eq!(header(&hdrs_gz, "content-encoding"), Some("gzip"));
    assert!(
        gz_body.len() * 2 < raw_html.len(),
        "gzip shell ({}) should be <50% of raw ({})",
        gz_body.len(),
        raw_html.len()
    );

    // 40-hex SHA blob & commit diff emit immutable Cache-Control.
    let bearer_admin = format!("Bearer {TOKEN}");
    let (sc_imm, hdrs_imm, _) = http_call(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/blob?ref={child_oid}&path=README.md"),
        &[],
        Some(bearer_admin.as_str()),
        &[],
    )
    .unwrap();
    assert_eq!(sc_imm, 200);
    assert!(
        header(&hdrs_imm, "cache-control")
            .unwrap_or("")
            .contains("immutable"),
        "SHA blob should be immutable: {hdrs_imm:?}"
    );

    // Compact + paginated changes endpoint strips touched_paths.
    let (code, compact_list) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{REPO}/changes?compact=1&limit=1&offset=0"),
        Some(TOKEN),
        None,
    );
    assert_eq!(code, 200);
    let arr = compact_list.as_array().expect("compact array");
    assert_eq!(arr.len(), 1);
    assert!(
        arr[0].get("touched_paths").is_none()
            || arr[0]["touched_paths"]
                .as_array()
                .is_some_and(Vec::is_empty),
        "compact listing must omit touched_paths: {}",
        arr[0]
    );

    // HTTP/1.1 Keep-Alive: two sequential requests on one single TcpStream.
    let mut ka = TcpStream::connect(addr).expect("connect keep-alive");
    ka.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    ka.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    ka.flush().unwrap();
    let mut ka_reader = BufReader::new(ka);
    let mut status1 = String::new();
    ka_reader.read_line(&mut status1).unwrap();
    assert!(status1.contains("200"), "req1 status: {status1}");
    let mut ka_seen = false;
    let mut cl1 = 0usize;
    loop {
        let mut h = String::new();
        ka_reader.read_line(&mut h).unwrap();
        if h == "\r\n" || h == "\n" || h.is_empty() {
            break;
        }
        if let Some((k, v)) = h.trim().split_once(':') {
            if k.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("keep-alive") {
                ka_seen = true;
            }
            if k.eq_ignore_ascii_case("content-length") {
                cl1 = v.trim().parse().unwrap_or(0);
            }
        }
    }
    assert!(
        ka_seen,
        "HTTP/1.1 response must advertise Connection: keep-alive"
    );
    let mut b1 = vec![0u8; cl1];
    ka_reader.read_exact(&mut b1).unwrap();

    // Second request on the exact same TCP connection with Connection: close.
    ka_reader
        .get_mut()
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    ka_reader.get_mut().flush().unwrap();
    let mut status2 = String::new();
    ka_reader.read_line(&mut status2).unwrap();
    assert!(
        status2.contains("200"),
        "second request on reused keep-alive socket failed: {status2}"
    );
}

#[test]
fn web_ui_cap19_batch_execute_and_ops_closed_loop_e2e() {
    let scratch = ScratchDir::new("cap19-ops");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let write_token = "webui-write-token-0004";
    let now = "2026-01-01T00:00:00Z";
    let rec = |id: &str, raw: &str, login: &str, role: &str| {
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
    let tokens = scratch.path().join("tokens.json");
    fs::write(
        &tokens,
        serde_json::to_vec_pretty(&json!([
            rec("tok-admin", TOKEN, "webui-admin", "admin"),
            rec(
                "tok-maint",
                MAINTAINER_TOKEN,
                "webui-maintainer",
                "maintainer"
            ),
            rec("tok-write", write_token, "webui-write", "write"),
            rec("tok-read", READ_TOKEN, "webui-read", "read"),
        ]))
        .unwrap(),
    )
    .unwrap();
    let log = scratch.path().join("graftd.log");
    let addr = free_addr();
    let log_file = fs::File::create(&log).expect("create daemon log");
    let child = Command::new(graftd_bin())
        .args([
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
        .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .expect("spawn graftd");
    let _daemon = Daemon { child };
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    // Seed primary repo with a required check for fail-closed CAP-19 execute.
    let ops_repo = "opsdemo";
    let (code, created) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": ops_repo,
            "default_branch": "main",
            "mode": "primary",
            "required_checks": ["ci/gate"],
        })),
    );
    assert_eq!(code, 201, "create opsdemo: {created}");

    let seed = scratch.path().join("seed-ops");
    fs::create_dir_all(seed.join("src")).unwrap();
    fs::write(seed.join("src/app.rs"), "pub fn v() -> u32 { 1 }\n").unwrap();
    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "Ops E2E"]);
    git_ok(&seed, &["config", "user.email", "ops@localhost"]);
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "base commit"]);
    let base_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let push_url = format!(
        "http://{TOKEN}@127.0.0.1:{}/{OWNER}/{ops_repo}.git",
        addr.port()
    );
    git_ok(&seed, &["push", push_url.as_str(), "main"]);

    // 1. Leases API: read 403, write 201 (path_prefix + issue), 409 conflict, list, delete.
    let leases_url = format!("/api/v1/repos/{OWNER}/{ops_repo}/leases");
    let (code, _) = api(
        addr,
        "POST",
        &leases_url,
        Some(READ_TOKEN),
        Some(
            &json!({"scope_kind": "path_prefix", "scope_value": "src/app.rs", "ttl_seconds": 1800}),
        ),
    );
    assert_eq!(code, 403, "read role cannot acquire lease");
    let (code, path_lease) = api(
        addr,
        "POST",
        &leases_url,
        Some(write_token),
        Some(
            &json!({"scope_kind": "path_prefix", "scope_value": "src/app.rs", "ttl_seconds": 1800}),
        ),
    );
    assert_eq!(code, 201, "write acquire path_prefix lease: {path_lease}");
    assert_eq!(path_lease["scope_kind"], "path_prefix");
    assert_eq!(path_lease["scope_value"], "src/app.rs");
    let (code, issue_lease) = api(
        addr,
        "POST",
        &leases_url,
        Some(write_token),
        Some(&json!({"scope_kind": "issue", "scope_value": "issue-99", "ttl_seconds": 1800})),
    );
    assert_eq!(code, 201, "write acquire issue lease: {issue_lease}");
    let issue_lease_id = issue_lease["id"]
        .as_str()
        .expect("issue lease id")
        .to_string();
    let (code, _) = api(
        addr,
        "POST",
        &leases_url,
        Some(MAINTAINER_TOKEN),
        Some(
            &json!({"scope_kind": "path_prefix", "scope_value": "src/app.rs", "ttl_seconds": 1800}),
        ),
    );
    assert_eq!(code, 409, "overlapping lease must return 409 conflict");
    let (code, listed) = api(addr, "GET", &leases_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200, "list leases: {listed}");
    assert_eq!(listed.as_array().map_or(0, Vec::len), 2);
    let (code, _) = api(
        addr,
        "DELETE",
        &format!("{leases_url}/{issue_lease_id}"),
        Some(write_token),
        None,
    );
    assert_eq!(code, 200, "delete issue lease");

    // 2. CAP-19 batch materialize + fail-closed execute + attested execute + lease auto-release.
    git_ok(&seed, &["checkout", "-b", "feat/ops", base_oid.as_str()]);
    fs::write(seed.join("src/app.rs"), "pub fn v() -> u32 { 2 }\n").unwrap();
    git_ok(&seed, &["add", "src/app.rs"]);
    git_ok(&seed, &["commit", "-m", "bump v"]);
    let head_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let writer_push_url = format!(
        "http://{write_token}@127.0.0.1:{}/{OWNER}/{ops_repo}.git",
        addr.port()
    );
    git_ok(
        &seed,
        &["push", writer_push_url.as_str(), "HEAD:refs/heads/feat/ops"],
    );
    let (code, ch) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{ops_repo}/changes"),
        Some(write_token),
        Some(&json!({
            "title": "Bump version",
            "source_ref": "refs/heads/feat/ops",
            "target_branch": "main",
            "base_oid": base_oid,
            "head_oid": head_oid,
            "state": "open",
        })),
    );
    assert_eq!(code, 201, "create change: {ch}");
    let ch_num = ch["number"].as_i64().expect("change number");

    let (code, plan) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{ops_repo}/train/plan"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({"changes": [ch_num], "materialize": true, "previous_base_oid": base_oid})),
    );
    assert_eq!(code, 200, "materialize plan: {plan}");
    let digest = plan["batch_digest"].as_str().expect("batch_digest");
    assert_eq!(digest.len(), 64, "batch_digest len: {plan}");
    let spec_oid = plan["speculative_commit_oid"]
        .as_str()
        .expect("speculative_commit_oid");
    assert_eq!(spec_oid.len(), 40, "speculative_commit_oid len: {plan}");
    assert!(
        plan["speculative_ref"]
            .as_str()
            .is_some_and(|s| s.starts_with("refs/graft/train/batch/")),
        "speculative_ref: {plan}"
    );
    assert_eq!(plan["drift_verdict"]["kind"], "unchanged", "drift: {plan}");

    let exec_url = format!("/api/v1/repos/{OWNER}/{ops_repo}/train/plan/execute");
    let exec_body = json!({"changes": [ch_num], "batch_digest": digest, "base_oid": base_oid});
    let (code, _) = api(addr, "POST", &exec_url, Some(write_token), Some(&exec_body));
    assert_eq!(code, 403, "write role cannot execute verified batch");
    let (code, missing_att) = api(
        addr,
        "POST",
        &exec_url,
        Some(MAINTAINER_TOKEN),
        Some(&exec_body),
    );
    assert_eq!(
        code, 409,
        "missing attestation must fail closed: {missing_att}"
    );
    assert!(
        missing_att.to_string().contains("ci/gate"),
        "409 must mention ci/gate: {missing_att}"
    );

    let (code, policy) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/{ops_repo}/policy"),
        Some(READ_TOKEN),
        None,
    );
    assert_eq!(code, 200, "get policy: {policy}");
    let policy_hash = policy["policy"]["policy_hash"]
        .as_str()
        .expect("policy_hash");
    let (code, att) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{ops_repo}/attestations"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "check_id": "ci/gate",
            "verdict": "pass",
            "base_oid": base_oid,
            "head_oid": spec_oid,
            "policy_hash": policy_hash,
        })),
    );
    assert_eq!(code, 201, "record attestation: {att}");

    let (code, exec_rep) = api(
        addr,
        "POST",
        &exec_url,
        Some(MAINTAINER_TOKEN),
        Some(&exec_body),
    );
    assert_eq!(code, 200, "execute verified batch: {exec_rep}");
    assert_eq!(exec_rep["landed_changes"], json!([ch_num]));
    assert_eq!(exec_rep["new_base_oid"], spec_oid);
    assert!(
        exec_rep["released_leases"].as_u64().unwrap_or(0) >= 1,
        "matching lease should auto-release: {exec_rep}"
    );
    let (code, leases_after) = api(addr, "GET", &leases_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200);
    assert_eq!(leases_after.as_array().map_or(99, Vec::len), 0);

    // 3. Bundle access toggle via PATCH /repos/{o}/{r}.
    let repo_url = format!("/api/v1/repos/{OWNER}/{ops_repo}");
    let (code, _) = api(
        addr,
        "PATCH",
        &repo_url,
        Some(write_token),
        Some(&json!({"bundle_access": {"kind": "public_read"}})),
    );
    assert_eq!(code, 403, "write role cannot toggle bundle_access");
    let (code, pub_cfg) = api(
        addr,
        "PATCH",
        &repo_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"bundle_access": {"kind": "public_read"}})),
    );
    assert_eq!(code, 200, "patch bundle_access=public_read: {pub_cfg}");
    assert_eq!(pub_cfg["bundle_access"]["kind"], "public_read");
    let (code, auth_cfg) = api(
        addr,
        "PATCH",
        &repo_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"bundle_access": {"kind": "authenticated"}})),
    );
    assert_eq!(code, 200, "patch bundle_access=authenticated: {auth_cfg}");
    assert!(
        auth_cfg.get("bundle_access").is_none()
            || auth_cfg["bundle_access"]["kind"] == "authenticated",
        "authenticated bundle_access should be omitted (default) or authenticated: {auth_cfg}"
    );

    // 4. ODB maintenance via POST /maintenance (not /maintain).
    let maint_url = format!("/api/v1/repos/{OWNER}/{ops_repo}/maintenance");
    let (code, _) = api(
        addr,
        "POST",
        &maint_url,
        Some(write_token),
        Some(&json!({})),
    );
    assert_eq!(code, 403, "write role cannot run maintenance");
    let (code, maint) = api(
        addr,
        "POST",
        &maint_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({})),
    );
    assert_eq!(code, 200, "maintenance: {maint}");
    for field in [
        "packs_before",
        "packs_after",
        "disk_bytes_before",
        "disk_bytes_after",
        "duration_ms",
    ] {
        assert!(
            maint.get(field).is_some(),
            "maintenance missing {field}: {maint}"
        );
    }

    // 5. Shadow sync via POST /shadow/sync against a local bare upstream repo.
    let upstream = scratch.path().join("upstream.git");
    fs::create_dir_all(&upstream).unwrap();
    git_ok(&upstream, &["init", "--bare", "-b", "main"]);
    let up_work = scratch.path().join("up-work");
    fs::create_dir_all(&up_work).unwrap();
    fs::write(up_work.join("README.md"), "upstream shadow seed\n").unwrap();
    git_ok(&up_work, &["init", "-b", "main"]);
    git_ok(&up_work, &["config", "user.name", "Upstream"]);
    git_ok(&up_work, &["config", "user.email", "up@localhost"]);
    git_ok(&up_work, &["add", "."]);
    git_ok(&up_work, &["commit", "-m", "upstream initial"]);
    let up_oid = git_ok(&up_work, &["rev-parse", "HEAD"]);
    let up_url = format!("file://{}", upstream.display());
    git_ok(&up_work, &["push", up_url.as_str(), "main"]);

    let (code, srepo) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": "shadow-sync-demo",
            "default_branch": "main",
            "mode": "shadow_read_only",
            "upstream_url": up_url,
        })),
    );
    assert_eq!(code, 201, "create shadow-sync-demo: {srepo}");
    let (code, synced) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/shadow-sync-demo/shadow/sync"),
        Some(MAINTAINER_TOKEN),
        Some(&json!({})),
    );
    assert_eq!(code, 200, "shadow sync: {synced}");
    assert_eq!(synced["base_oid"], up_oid);
    let (code, sstat) = api(
        addr,
        "GET",
        &format!("/api/v1/repos/{OWNER}/shadow-sync-demo/shadow/status"),
        Some(READ_TOKEN),
        None,
    );
    assert_eq!(code, 200, "shadow status: {sstat}");
    assert_eq!(sstat["base_oid"], up_oid);
}

#[test]
fn web_ui_wave12_peer_heal_and_policy_readiness_e2e() {
    let scratch = ScratchDir::new("wave12-ops");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let write_token = "webui-write-token-0012";
    let now = "2026-01-01T00:00:00Z";
    let rec = |id: &str, raw: &str, login: &str, role: &str| {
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
    let tokens = scratch.path().join("tokens.json");
    fs::write(
        &tokens,
        serde_json::to_vec_pretty(&json!([
            rec("tok-admin", TOKEN, "webui-admin", "admin"),
            rec(
                "tok-maint",
                MAINTAINER_TOKEN,
                "webui-maintainer",
                "maintainer"
            ),
            rec("tok-write", write_token, "webui-write", "write"),
            rec("tok-read", READ_TOKEN, "webui-read", "read"),
        ]))
        .unwrap(),
    )
    .unwrap();
    let log = scratch.path().join("graftd.log");
    let addr = free_addr();
    let log_file = fs::File::create(&log).expect("create daemon log");
    let child = Command::new(graftd_bin())
        .args([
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
        .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
        .stdout(Stdio::from(log_file.try_clone().unwrap()))
        .stderr(Stdio::from(log_file))
        .spawn()
        .expect("spawn graftd");
    let _daemon = Daemon { child };
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }

    // 1. Persisted policy summary UI data contract via PATCH + GET /api/v1/repos/{o}/{r}.
    let policy_repo = "policydemo";
    let policy_url = format!("/api/v1/repos/{OWNER}/{policy_repo}");
    let (code, created_pol) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": policy_repo,
            "default_branch": "main",
            "mode": "primary",
        })),
    );
    assert_eq!(code, 201, "create policydemo: {created_pol}");
    let (code, default_cfg) = api(addr, "GET", &policy_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200, "get default policy cfg: {default_cfg}");
    assert!(
        default_cfg["required_checks"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "default required_checks must be empty/omitted: {default_cfg}"
    );
    assert!(
        default_cfg["scan_exclude_globs"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "default scan_exclude_globs must be empty/omitted: {default_cfg}"
    );
    assert_eq!(
        default_cfg
            .get("closed_change_retention_seconds")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        0,
        "default closed_change_retention_seconds must be 0/omitted: {default_cfg}"
    );

    let policy_patch = json!({
        "required_checks": ["ci/unit", "ci/lint"],
        "scan_exclude_globs": ["fixtures/**", "testdata/*.bin"],
        "closed_change_retention_seconds": 86400,
    });
    let (code, denied) = api(
        addr,
        "PATCH",
        &policy_url,
        Some(write_token),
        Some(&policy_patch),
    );
    assert_eq!(code, 403, "write role cannot patch policy: {denied}");

    let (code, patched_pol) = api(
        addr,
        "PATCH",
        &policy_url,
        Some(MAINTAINER_TOKEN),
        Some(&policy_patch),
    );
    assert_eq!(code, 200, "patch policy: {patched_pol}");
    let (code, fetched_pol) = api(addr, "GET", &policy_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200, "get patched policy: {fetched_pol}");
    for resp in [&patched_pol, &fetched_pol] {
        assert_eq!(resp["required_checks"], json!(["ci/unit", "ci/lint"]));
        assert_eq!(
            resp["scan_exclude_globs"],
            json!(["fixtures/**", "testdata/*.bin"])
        );
        assert_eq!(resp["closed_change_retention_seconds"], json!(86400));
    }

    let (code, cleared_pol) = api(
        addr,
        "PATCH",
        &policy_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({
            "required_checks": [],
            "scan_exclude_globs": [],
            "closed_change_retention_seconds": 0,
        })),
    );
    assert_eq!(code, 200, "clear policy: {cleared_pol}");
    let (code, fetched_cleared) = api(addr, "GET", &policy_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200, "get cleared policy: {fetched_cleared}");
    assert!(
        fetched_cleared["required_checks"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "cleared required_checks must be empty/omitted: {fetched_cleared}"
    );
    assert!(
        fetched_cleared["scan_exclude_globs"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "cleared scan_exclude_globs must be empty/omitted: {fetched_cleared}"
    );
    assert_eq!(
        fetched_cleared
            .get("closed_change_retention_seconds")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        0,
        "cleared closed_change_retention_seconds must be 0/omitted: {fetched_cleared}"
    );

    // 2. Peer heal UI data contract: diverged state, RBAC 403, 200 heal, 409 conflict_paths.
    let heal_repo = "healdemo";
    let peer = scratch.path().join("peer.git");
    fs::create_dir_all(&peer).unwrap();
    git_ok(&peer, &["init", "--bare", "-b", "main"]);
    let (code, created_heal) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": heal_repo,
            "default_branch": "main",
            "mode": "primary",
            "upstream_url": peer.to_str().unwrap(),
        })),
    );
    assert_eq!(code, 201, "create healdemo: {created_heal}");

    let base_work = scratch.path().join("heal-base");
    fs::create_dir_all(&base_work).unwrap();
    fs::write(base_work.join("README.md"), "base\n").unwrap();
    fs::write(base_work.join("shared.txt"), "base-shared\n").unwrap();
    git_ok(&base_work, &["init", "-b", "main"]);
    git_ok(&base_work, &["config", "user.name", "WebUI E2E"]);
    git_ok(&base_work, &["config", "user.email", "webui@localhost"]);
    git_ok(&base_work, &["add", "."]);
    git_ok(&base_work, &["commit", "-m", "shared base"]);
    let graft_url = format!(
        "http://{TOKEN}@127.0.0.1:{}/{OWNER}/{heal_repo}.git",
        addr.port()
    );
    git_ok(&base_work, &["push", graft_url.as_str(), "main"]);
    git_ok(&base_work, &["push", peer.to_str().unwrap(), "main"]);

    let graft_bare = data
        .join("dp-repos")
        .join(OWNER)
        .join(heal_repo)
        .join("repo.git");
    let graft_w1 = scratch.path().join("heal-local-w1");
    let _local_a =
        clone_and_commit_file(&graft_bare, &graft_w1, "local_only.txt", "L\n", "local A");
    git_ok(&graft_w1, &["push", graft_url.as_str(), "main"]);
    let peer_w1 = scratch.path().join("heal-peer-w1");
    let _peer_b = clone_and_commit_file(&peer, &peer_w1, "peer_only.txt", "P\n", "peer B");
    git_ok(&peer_w1, &["push", "origin", "main"]);

    let peer_url = format!("/api/v1/repos/{OWNER}/{heal_repo}/peer");
    let sync_url = format!("{peer_url}/sync");
    let heal_url = format!("{peer_url}/heal");

    let (code, synced_div) = api(addr, "POST", &sync_url, Some(write_token), None);
    assert_eq!(code, 200, "sync diverge: {synced_div}");
    assert_eq!(synced_div["state"]["kind"], "diverged");
    assert!(
        synced_div["diverged_change_number"]
            .as_i64()
            .is_some_and(|n| n > 0),
        "diverged_change_number missing: {synced_div}"
    );
    let (code, get_div) = api(addr, "GET", &peer_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200, "get diverged peer: {get_div}");
    assert_eq!(get_div["state"]["kind"], "diverged");

    let (code, denied_heal) = api(addr, "POST", &heal_url, Some(write_token), Some(&json!({})));
    assert_eq!(code, 403, "write role must not heal peer: {denied_heal}");

    let (code, healed) = api(
        addr,
        "POST",
        &heal_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({})),
    );
    assert_eq!(code, 200, "clean peer heal: {healed}");
    assert_eq!(healed["outcome"]["kind"], "healed_synced");
    assert!(
        healed["merged_commit_oid"]
            .as_str()
            .is_some_and(|s| s.len() == 40 && s.chars().all(|c| c.is_ascii_hexdigit())),
        "merged_commit_oid must be 40-hex: {healed}"
    );
    assert_eq!(healed["peer_status"]["state"]["kind"], "synced");
    let (code, get_synced) = api(addr, "GET", &peer_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200, "get synced peer: {get_synced}");
    assert_eq!(get_synced["state"]["kind"], "synced");

    // Conflicting divergence returns 409 with structured conflict_paths.
    let graft_w2 = scratch.path().join("heal-local-w2");
    let _local_c = clone_and_commit_file(
        &graft_bare,
        &graft_w2,
        "shared.txt",
        "local-conflict\n",
        "local conflict",
    );
    git_ok(&graft_w2, &["push", graft_url.as_str(), "main"]);
    let peer_w2 = scratch.path().join("heal-peer-w2");
    let _peer_c = clone_and_commit_file(
        &peer,
        &peer_w2,
        "shared.txt",
        "peer-conflict\n",
        "peer conflict",
    );
    git_ok(&peer_w2, &["push", "origin", "main"]);

    let (code, sync_conflict) = api(addr, "POST", &sync_url, Some(write_token), None);
    assert_eq!(code, 200, "sync conflict: {sync_conflict}");
    assert_eq!(sync_conflict["state"]["kind"], "diverged");

    let (code, conflict_body) = api(
        addr,
        "POST",
        &heal_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({})),
    );
    assert_eq!(code, 409, "conflict peer heal must be 409: {conflict_body}");
    assert_eq!(conflict_body["outcome"]["kind"], "conflict_manual_required");
    let conflict_paths: Vec<&str> = conflict_body["conflict_paths"]
        .as_array()
        .expect("conflict_paths array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        conflict_paths.contains(&"shared.txt"),
        "expected shared.txt in conflict_paths: {conflict_paths:?}"
    );
    assert!(
        conflict_body["error"]
            .as_str()
            .is_some_and(|s| !s.is_empty()),
        "409 response must carry non-empty error: {conflict_body}"
    );
}

fn spawn_daemon_with_env(
    addr: SocketAddr,
    data: &Path,
    tokens: &Path,
    log: &Path,
    extra_env: &[(&str, &str)],
) -> Daemon {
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
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let child = cmd.spawn().expect("spawn graftd");
    let guard = Daemon { child };
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok((200, _, _)) = http_call(addr, "GET", "/healthz", &[], None, &[]) {
            return guard;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("graftd failed healthz; see {}", log.display());
}

fn write_four_role_tokens(dir: &Path, write_token: &str) -> PathBuf {
    let now = "2026-01-01T00:00:00Z";
    let rec = |id: &str, raw: &str, login: &str, role: &str| {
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
    let path = dir.join("tokens.json");
    fs::write(
        &path,
        serde_json::to_vec_pretty(&json!([
            rec("tok-admin", TOKEN, "webui-admin", "admin"),
            rec(
                "tok-maint",
                MAINTAINER_TOKEN,
                "webui-maintainer",
                "maintainer"
            ),
            rec("tok-write", write_token, "webui-write", "write"),
            rec("tok-read", READ_TOKEN, "webui-read", "read"),
        ]))
        .unwrap(),
    )
    .unwrap();
    path
}

fn run_wave13_ui_vm_checks(scratch: &Path, fixtures: &Value) {
    let script_path = scratch.join("web_ui_script_0.js");
    let fixtures_path = scratch.join("wave13_fixtures.json");
    let harness_path = scratch.join("verify_wave13_ui.js");
    fs::write(&fixtures_path, serde_json::to_vec_pretty(fixtures).unwrap())
        .expect("write wave13 fixtures");
    let harness = r#"
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const src = fs.readFileSync(process.argv[2], 'utf8');
const fx = JSON.parse(fs.readFileSync(process.argv[3], 'utf8'));

assert.ok(src.includes('\ninitTheme();'), 'expected initTheme() boot marker');
const patched = src.replace(
  '\ninitTheme();',
  '\nglobalThis.__graftTest = { paintHealth, renderReadiness, formatBundleOutcome, renderMaintainResult, state };\nreturn;\ninitTheme();'
);

const statusbar = { innerHTML: '', textContent: '' };
const makeDummy = () => ({
  addEventListener() {},
  textContent: '',
  innerHTML: '',
  className: '',
  hidden: false,
  value: '',
  style: {},
  classList: { add() {}, remove() {}, toggle() {} },
  focus() {},
  setAttribute() {},
});

const ctx = {
  location: { pathname: '/', hash: '#/', origin: 'http://127.0.0.1' },
  localStorage: { getItem: () => null, setItem() {}, removeItem() {} },
  document: {
    documentElement: { setAttribute() {} },
    querySelector: (sel) => (sel === '#statusbar' ? statusbar : makeDummy()),
    querySelectorAll: () => [],
    addEventListener() {},
    createElement: makeDummy,
  },
  window: { addEventListener() {}, innerWidth: 1440 },
  navigator: {},
  fetch: () => Promise.reject(new Error('unused')),
  setTimeout,
  clearTimeout,
  console,
  encodeURIComponent,
  URL,
  Date,
  Math,
  Number,
  String,
  Array,
  Object,
  Boolean,
  JSON,
};
ctx.globalThis = ctx;
vm.runInNewContext(patched, ctx, { filename: 'web_ui_script_0.js' });
const ui = ctx.__graftTest;
assert.ok(ui, 'exported UI helpers');

// 1. paintHealth with real metrics + fleet train data, zero-diverged, and null fleet.
ui.paintHealth(fx.metrics, null);
const summaryNull = statusbar.innerHTML.match(/<summary>[\s\S]*?<\/summary>/)[0];
assert.ok(!statusbar.innerHTML.includes('Train queue'), 'null fleet omits Train queue');
assert.ok(!statusbar.innerHTML.includes('Diverged peers'), 'null fleet omits Diverged peers');

ui.paintHealth(fx.metrics, fx.fleet);
const summaryFleet = statusbar.innerHTML.match(/<summary>[\s\S]*?<\/summary>/)[0];
assert.equal(summaryFleet, summaryNull, 'collapsed summary markup must stay unchanged');
const expectedQueue = `${fx.fleet.total_clean} clean / ${fx.fleet.total_blocked} blocked`;
assert.ok(statusbar.innerHTML.includes('Train queue'), 'fleet shows Train queue');
assert.ok(statusbar.innerHTML.includes(expectedQueue), `missing ${expectedQueue} in ${statusbar.innerHTML}`);
assert.ok(statusbar.innerHTML.includes('Diverged peers'), 'diverged_peers > 0 shown');
assert.ok(statusbar.innerHTML.includes(`<dd>${fx.fleet.diverged_peers}</dd>`), 'diverged peer count rendered');

ui.paintHealth(fx.metrics, Object.assign({}, fx.fleet, { diverged_peers: 0 }));
assert.ok(statusbar.innerHTML.includes('Train queue'), 'zero-diverged fleet still shows Train queue');
assert.ok(!statusbar.innerHTML.includes('Diverged peers'), 'zero diverged_peers omitted');

// 2. renderReadiness hotspot_paths escaping and maintainer+ button gating.
ui.state.me = { role: 'maintainer' };
const maintHtml = ui.renderReadiness('uiowner', 'traindemo', {
  mode: 'primary',
  hotspot_paths: ['Cargo.lock', 'src/<img onerror=1>'],
});
assert.ok(maintHtml.includes('Hotspot paths'), 'non-empty hotspot_paths rendered');
assert.ok(maintHtml.includes('Cargo.lock'), 'hotspot chip rendered');
assert.ok(maintHtml.includes('&lt;img onerror=1&gt;'), 'hotspot chip HTML-escaped');
assert.ok(!maintHtml.includes('<img'), 'no raw injected img tag');
assert.ok(maintHtml.includes('id="runMaintainBundleBtn"'), 'maintainer sees runMaintainBundleBtn');
assert.ok(maintHtml.includes('data-act="run-maintain-bundle"'), 'maintainer sees run-maintain-bundle act');
assert.ok(maintHtml.includes('Maintain + Bundle'), 'maintainer sees Maintain + Bundle label');

const emptyHotspotHtml = ui.renderReadiness('uiowner', 'traindemo', {
  mode: 'primary',
  hotspot_paths: [],
});
assert.ok(!emptyHotspotHtml.includes('Hotspot paths'), 'empty hotspot_paths omitted');

ui.state.me = { role: 'read' };
const readHtml = ui.renderReadiness('uiowner', 'traindemo', {
  mode: 'primary',
  hotspot_paths: ['Cargo.lock'],
});
assert.ok(!readHtml.includes('runMaintainBundleBtn'), 'read role hides Maintain + Bundle');
assert.ok(!readHtml.includes('data-act="run-maintain-bundle"'), 'read role hides action');

// 3. formatBundleOutcome + renderMaintainResult across real API outputs and edge cases.
const notReq = ui.formatBundleOutcome(fx.maint_not_req);
assert.equal(notReq.text, 'Not requested');
const notReqHtml = ui.renderMaintainResult(fx.maint_not_req);
assert.ok(notReqHtml.includes('Not requested'), `not_requested html: ${notReqHtml}`);
assert.ok(!notReqHtml.includes('maintainBundleUri'), 'not_requested omits bundle URI note');

const refreshed = ui.formatBundleOutcome(fx.maint_refreshed);
assert.ok(refreshed.text.startsWith('Refreshed \u00b7 '), `refreshed text: ${refreshed.text}`);
const refreshedHtml = ui.renderMaintainResult(fx.maint_refreshed);
assert.ok(refreshedHtml.includes('Refreshed \u00b7 '), `refreshed html: ${refreshedHtml}`);

const advRefreshedHtml = ui.renderMaintainResult({
  bundle_outcome: {
    kind: 'refreshed',
    bundle_bytes: 2048,
    bundle_uri: 'https://cdn.example.com/<xss>&"q"',
  },
});
assert.ok(advRefreshedHtml.includes('Refreshed \u00b7 2.0\u00a0KiB'), advRefreshedHtml);
assert.ok(advRefreshedHtml.includes('id="maintainBundleUri"'), advRefreshedHtml);
assert.ok(advRefreshedHtml.includes('&lt;xss&gt;&amp;&quot;q&quot;'), advRefreshedHtml);
assert.ok(!advRefreshedHtml.includes('<xss>'), 'no raw injected xss tag');

const noUriRefreshedHtml = ui.renderMaintainResult({
  bundle_outcome: { kind: 'refreshed', bundle_bytes: 512, bundle_uri: '' },
});
assert.ok(!noUriRefreshedHtml.includes('maintainBundleUri'), 'empty bundle_uri omits note');

const skipped = ui.formatBundleOutcome(fx.maint_skipped);
assert.ok(skipped.text.startsWith('Skipped (budget: '), `skipped text: ${skipped.text}`);
assert.ok(skipped.text.includes(', reclaimed '), `skipped reclaimed: ${skipped.text}`);
assert.ok(
  skipped.text.includes(` \u00b7 ${fx.maint_skipped.bundle_outcome.reclaimed_files} files)`),
  `skipped files: ${skipped.text}`
);
const skippedHtml = ui.renderMaintainResult(fx.maint_skipped);
assert.ok(skippedHtml.includes('Skipped (budget: '), skippedHtml);

const legacy = ui.formatBundleOutcome({ bundle_bytes: 4096 });
assert.equal(legacy.text, '4.0\u00a0KiB');
assert.equal(legacy.uri, '');
const legacyHtml = ui.renderMaintainResult({ bundle_bytes: 4096 });
assert.ok(legacyHtml.includes('4.0\u00a0KiB'), legacyHtml);
"#;
    fs::write(&harness_path, harness).expect("write wave13 node harness");
    let out = Command::new("node")
        .args([
            harness_path.to_str().unwrap(),
            script_path.to_str().unwrap(),
            fixtures_path.to_str().unwrap(),
        ])
        .output()
        .expect("run wave13 node harness");
    assert!(
        out.status.success(),
        "wave13 JS render check failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn web_ui_wave13_fleet_train_hotspot_and_bundle_outcome_e2e() {
    let scratch = ScratchDir::new("wave13-ui");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let write_token = "webui-write-token-0013";
    let tokens = write_four_role_tokens(scratch.path(), write_token);
    let log = scratch.path().join("graftd.log");
    let addr = free_addr();
    let daemon = spawn_daemon_with_env(
        addr,
        &data,
        &tokens,
        &log,
        &[("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")],
    );

    // 1. hotspot_paths RBAC, persistence, clear, and restore.
    let train_repo = "traindemo";
    let train_repo_url = format!("/api/v1/repos/{OWNER}/{train_repo}");
    let (code, created_train) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": train_repo,
            "default_branch": "main",
            "mode": "primary",
        })),
    );
    assert_eq!(code, 201, "create traindemo: {created_train}");
    let hotspots = json!(["Cargo.lock", "schema/core.json"]);
    let (code, denied) = api(
        addr,
        "PATCH",
        &train_repo_url,
        Some(write_token),
        Some(&json!({"hotspot_paths": hotspots})),
    );
    assert_eq!(code, 403, "write role cannot patch hotspot_paths: {denied}");
    let (code, patched_hs) = api(
        addr,
        "PATCH",
        &train_repo_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"hotspot_paths": hotspots})),
    );
    assert_eq!(code, 200, "patch hotspot_paths: {patched_hs}");
    assert_eq!(patched_hs["hotspot_paths"], hotspots);
    let (code, fetched_hs) = api(addr, "GET", &train_repo_url, Some(READ_TOKEN), None);
    assert_eq!(code, 200, "get hotspot_paths: {fetched_hs}");
    assert_eq!(fetched_hs["hotspot_paths"], hotspots);
    let (code, cleared_hs) = api(
        addr,
        "PATCH",
        &train_repo_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"hotspot_paths": []})),
    );
    assert_eq!(code, 200, "clear hotspot_paths: {cleared_hs}");
    assert!(
        cleared_hs["hotspot_paths"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "cleared hotspot_paths must be empty/omitted: {cleared_hs}"
    );
    let (code, restored_hs) = api(
        addr,
        "PATCH",
        &train_repo_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"hotspot_paths": hotspots})),
    );
    assert_eq!(code, 200, "restore hotspot_paths: {restored_hs}");

    // 2. Seed traindemo with 2 clean + 1 conflicting change on the speculative train.
    let seed = scratch.path().join("seed-train");
    fs::create_dir_all(&seed).unwrap();
    fs::write(seed.join("shared.txt"), "base\n").unwrap();
    fs::write(seed.join("clean.txt"), "base\n").unwrap();
    git_ok(&seed, &["init", "-b", "main"]);
    git_ok(&seed, &["config", "user.name", "WebUI Wave13"]);
    git_ok(&seed, &["config", "user.email", "wave13@localhost"]);
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "base commit"]);
    let base_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
    let train_push_url = format!(
        "http://{TOKEN}@127.0.0.1:{}/{OWNER}/{train_repo}.git",
        addr.port()
    );
    git_ok(&seed, &["push", train_push_url.as_str(), "main"]);

    let writer_train_push_url = format!(
        "http://{write_token}@127.0.0.1:{}/{OWNER}/{train_repo}.git",
        addr.port()
    );
    let changes_url = format!("/api/v1/repos/{OWNER}/{train_repo}/changes");
    for (branch, file, body, title) in [
        ("feat/conflict-a", "shared.txt", "one\n", "Conflict A"),
        ("feat/conflict-b", "shared.txt", "two\n", "Conflict B"),
        ("feat/clean", "clean.txt", "updated\n", "Clean update"),
    ] {
        git_ok(&seed, &["checkout", "-b", branch, base_oid.as_str()]);
        fs::write(seed.join(file), body).unwrap();
        git_ok(&seed, &["add", file]);
        git_ok(&seed, &["commit", "-m", title]);
        let head_oid = git_ok(&seed, &["rev-parse", "HEAD"]);
        let refspec = format!("HEAD:refs/heads/{branch}");
        git_ok(
            &seed,
            &["push", writer_train_push_url.as_str(), refspec.as_str()],
        );
        let (code, ch) = api(
            addr,
            "POST",
            &changes_url,
            Some(write_token),
            Some(&json!({
                "title": title,
                "source_ref": format!("refs/heads/{branch}"),
                "target_branch": "main",
                "base_oid": base_oid,
                "head_oid": head_oid,
                "state": "open",
            })),
        );
        assert_eq!(code, 201, "create {title}: {ch}");
    }

    // 3. Seed divdemo with a diverged peer so fleet/train reports diverged_peers == 1.
    let div_repo = "divdemo";
    let peer = scratch.path().join("div-peer.git");
    fs::create_dir_all(&peer).unwrap();
    git_ok(&peer, &["init", "--bare", "-b", "main"]);
    let (code, created_div) = api(
        addr,
        "POST",
        "/api/v1/repos",
        Some(TOKEN),
        Some(&json!({
            "owner": OWNER,
            "name": div_repo,
            "default_branch": "main",
            "mode": "primary",
            "upstream_url": peer.to_str().unwrap(),
        })),
    );
    assert_eq!(code, 201, "create divdemo: {created_div}");
    let div_base = scratch.path().join("div-base");
    fs::create_dir_all(&div_base).unwrap();
    fs::write(div_base.join("README.md"), "div base\n").unwrap();
    git_ok(&div_base, &["init", "-b", "main"]);
    git_ok(&div_base, &["config", "user.name", "WebUI Wave13"]);
    git_ok(&div_base, &["config", "user.email", "wave13@localhost"]);
    git_ok(&div_base, &["add", "."]);
    git_ok(&div_base, &["commit", "-m", "shared base"]);
    let div_push_url = format!(
        "http://{TOKEN}@127.0.0.1:{}/{OWNER}/{div_repo}.git",
        addr.port()
    );
    git_ok(&div_base, &["push", div_push_url.as_str(), "main"]);
    git_ok(&div_base, &["push", peer.to_str().unwrap(), "main"]);

    let div_bare = data
        .join("dp-repos")
        .join(OWNER)
        .join(div_repo)
        .join("repo.git");
    let div_local = scratch.path().join("div-local");
    let _ = clone_and_commit_file(&div_bare, &div_local, "local.txt", "L\n", "local diverge");
    git_ok(&div_local, &["push", div_push_url.as_str(), "main"]);
    let div_peer = scratch.path().join("div-peer-work");
    let _ = clone_and_commit_file(&peer, &div_peer, "peer.txt", "P\n", "peer diverge");
    git_ok(&div_peer, &["push", "origin", "main"]);
    let (code, synced_div) = api(
        addr,
        "POST",
        &format!("/api/v1/repos/{OWNER}/{div_repo}/peer/sync"),
        Some(write_token),
        None,
    );
    assert_eq!(code, 200, "sync divdemo: {synced_div}");
    assert_eq!(synced_div["state"]["kind"], "diverged");

    // 4. GET /api/v1/fleet/train & /api/v1/metrics.
    let (code, _) = api(addr, "GET", "/api/v1/fleet/train", None, None);
    assert_eq!(code, 401, "unauthenticated fleet/train must return 401");
    let (code, fleet) = api(addr, "GET", "/api/v1/fleet/train", Some(READ_TOKEN), None);
    assert_eq!(code, 200, "fleet/train: {fleet}");
    assert!(
        fleet["total_clean"].as_u64().unwrap_or(0) >= 1,
        "expected total_clean >= 1: {fleet}"
    );
    assert!(
        fleet["total_blocked"].as_u64().unwrap_or(0) >= 1,
        "expected total_blocked >= 1: {fleet}"
    );
    assert_eq!(fleet["diverged_peers"], json!(1), "fleet/train: {fleet}");
    let (code, metrics) = api(addr, "GET", "/api/v1/metrics", Some(READ_TOKEN), None);
    assert_eq!(code, 200, "metrics: {metrics}");

    // 5. POST /maintenance with {}, {refresh_bundle: true}, and over-budget skipped_budget.
    let maint_url = format!("/api/v1/repos/{OWNER}/{train_repo}/maintenance");
    let (code, denied_maint) = api(
        addr,
        "POST",
        &maint_url,
        Some(write_token),
        Some(&json!({"refresh_bundle": true})),
    );
    assert_eq!(
        code, 403,
        "write role cannot refresh bundle: {denied_maint}"
    );
    let (code, maint_not_req) = api(
        addr,
        "POST",
        &maint_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({})),
    );
    assert_eq!(code, 200, "maintenance default: {maint_not_req}");
    assert_eq!(
        maint_not_req["bundle_outcome"]["kind"], "not_requested",
        "expected not_requested: {maint_not_req}"
    );
    let (code, maint_refreshed) = api(
        addr,
        "POST",
        &maint_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"refresh_bundle": true})),
    );
    assert_eq!(code, 200, "maintenance refresh_bundle: {maint_refreshed}");
    assert_eq!(
        maint_refreshed["bundle_outcome"]["kind"], "refreshed",
        "expected refreshed: {maint_refreshed}"
    );
    assert!(
        maint_refreshed["bundle_outcome"]["bundle_bytes"]
            .as_i64()
            .unwrap_or(0)
            > 0,
        "expected positive bundle_bytes: {maint_refreshed}"
    );
    assert!(
        maint_refreshed["bundle_outcome"]["bundle_uri"].is_string(),
        "expected string bundle_uri: {maint_refreshed}"
    );

    // Restart with a 1-byte bundle budget limit to exercise skipped_budget reclamation.
    drop(daemon);
    let log2 = scratch.path().join("graftd-budget.log");
    let addr2 = free_addr();
    let _daemon2 = spawn_daemon_with_env(
        addr2,
        &data,
        &tokens,
        &log2,
        &[
            ("GRAFT_ALLOW_LOCAL_UPSTREAM", "1"),
            ("GRAFT_BUNDLE_MAX_REPO_BYTES", "1"),
        ],
    );
    let (code, maint_skipped) = api(
        addr2,
        "POST",
        &maint_url,
        Some(MAINTAINER_TOKEN),
        Some(&json!({"refresh_bundle": true})),
    );
    assert_eq!(code, 200, "maintenance skipped_budget: {maint_skipped}");
    let skipped = &maint_skipped["bundle_outcome"];
    assert_eq!(
        skipped["kind"], "skipped_budget",
        "expected skipped_budget: {maint_skipped}"
    );
    assert!(skipped["repo_bytes"].as_i64().unwrap_or(0) > 1, "{skipped}");
    assert_eq!(skipped["limit_bytes"], json!(1), "{skipped}");
    assert!(
        skipped["reclaimed_files"].as_u64().unwrap_or(0) >= 2,
        "{skipped}"
    );
    assert!(
        skipped["reclaimed_bytes"].as_u64().unwrap_or(0) > 0,
        "{skipped}"
    );

    // 6. Verify extracted Web UI JS renders real API payloads & escapes adversarial strings.
    let (sc, _, body) = http_call(addr2, "GET", "/", &[], None, &[]).expect("GET /");
    assert_eq!(sc, 200, "GET / status");
    let html = String::from_utf8_lossy(&body);
    assert_html_scripts_valid_with_node(&html, scratch.path());
    let fixtures = json!({
        "metrics": metrics,
        "fleet": fleet,
        "maint_not_req": maint_not_req,
        "maint_refreshed": maint_refreshed,
        "maint_skipped": maint_skipped,
    });
    run_wave13_ui_vm_checks(scratch.path(), &fixtures);
}
