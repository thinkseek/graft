//! Permanent V2 real-binary / real-git / real-TLS / real-HTTP2 proofs for
//! ADR-015 Link 3 (#12 rustls+h2+dynamic allowRefInWant, #54 native HTTPS
//! ingress + fail-closed non-loopback auth, Epic #1) and the full AI-agent
//! seamless drop-in Git workflow.
//!
//! Zero mocks: ephemeral self-signed certificates are generated with `openssl`,
//! the compiled `graftd` / `graft-git` / `graft` binaries are spawned, and the
//! pinned real `git` plus `/usr/bin/curl --http2` drive real wire traffic.

#![forbid(unsafe_code)]

use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const ADMIN_TOKEN: &str = "link3-e2e-admin-token";

// ---------------------------------------------------------------------------
// Binary / tool resolution
// ---------------------------------------------------------------------------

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

/// Locate a sibling workspace binary (`graft-git` / `graft`), honoring explicit
/// env overrides and the shared CARGO_TARGET_DIR.
fn workspace_bin(name: &str, env_key: &str) -> PathBuf {
    if let Ok(p) = std::env::var(env_key)
        && Path::new(&p).is_file()
    {
        return PathBuf::from(p);
    }
    let exe_dir = graftd_bin()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    for cand in [
        exe_dir.join(name),
        cargo_target_dir().join("debug").join(name),
        cargo_target_dir().join(name),
    ] {
        if cand.is_file() {
            return cand;
        }
    }
    PathBuf::from(name)
}

fn graft_git_bin() -> PathBuf {
    workspace_bin("graft-git", "GRAFT_GIT_BIN")
}

fn graft_bin() -> PathBuf {
    workspace_bin("graft", "GRAFT_BIN")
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

fn curl_bin() -> String {
    if Path::new("/usr/bin/curl").is_file() {
        "/usr/bin/curl".to_string()
    } else {
        "curl".to_string()
    }
}

fn openssl_bin() -> String {
    if Path::new("/usr/bin/openssl").is_file() {
        "/usr/bin/openssl".to_string()
    } else {
        "openssl".to_string()
    }
}

fn free_port() -> u16 {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("addr").port()
}

// ---------------------------------------------------------------------------
// Scratch directory + process guards
// ---------------------------------------------------------------------------

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let p = std::env::temp_dir().join(format!(
            "graftd-link3-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&p).expect("scratch dir");
        Self(p)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DaemonGuard {
    child: Child,
}

impl DaemonGuard {
    fn spawn_graftd(args: &[String], data_dir: &Path) -> Self {
        let log = data_dir.join("graftd-e2e.log");
        let log_file = fs::File::create(&log).expect("log file");
        let child = Command::new(graftd_bin())
            .args(args)
            .env("GRAFT_ADMIN_TOKEN", ADMIN_TOKEN)
            .env_remove("GRAFT_AUTH_MODE")
            .current_dir(data_dir)
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        Self { child }
    }

    fn wait_https_health(port: u16, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        let url = format!("https://127.0.0.1:{port}/healthz");
        while Instant::now() < deadline {
            let out = Command::new(curl_bin())
                .args(["-k", "-sS", "-o", "/dev/null", "-w", "%{http_code}", &url])
                .output();
            if let Ok(o) = out
                && o.status.success()
                && String::from_utf8_lossy(&o.stdout).trim() == "200"
            {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("graftd HTTPS healthz did not become ready on {port}");
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Guard for the detached `graftd httpd-compat -k start` daemon.
struct CompatGuard {
    root: PathBuf,
}

impl CompatGuard {
    fn start(root: &Path, port: u16, http2: bool) -> Self {
        let mut args = vec![
            "httpd-compat".to_string(),
            "-d".to_string(),
            root.display().to_string(),
            "-c".to_string(),
            format!("Listen 127.0.0.1:{port}"),
            "-DSSL".to_string(),
        ];
        if http2 {
            args.push("-DHTTP2".to_string());
        }
        args.push("-k".to_string());
        args.push("start".to_string());
        let status = Command::new(graftd_bin())
            .args(&args)
            .status()
            .expect("start httpd-compat");
        assert!(status.success(), "httpd-compat start failed: {status}");
        // The starter waits for TCP readiness; give TLS a moment.
        std::thread::sleep(Duration::from_millis(300));
        Self {
            root: root.to_path_buf(),
        }
    }
}

impl Drop for CompatGuard {
    fn drop(&mut self) {
        let _ = Command::new(graftd_bin())
            .args([
                "httpd-compat",
                "-d",
                &self.root.display().to_string(),
                "-k",
                "stop",
            ])
            .status();
        // Belt-and-braces: terminate anything still bound to this pidfile.
        if let Ok(raw) = fs::read_to_string(self.root.join("httpd.pid"))
            && let Ok(pid) = raw.trim().parse::<i32>()
            && pid > 0
        {
            let _ = Command::new("/bin/kill")
                .args(["-TERM", &pid.to_string()])
                .status();
        }
    }
}

// ---------------------------------------------------------------------------
// Cert + process helpers
// ---------------------------------------------------------------------------

fn make_combined_pem(dir: &Path) -> PathBuf {
    let pem = dir.join("httpd.pem");
    let out = Command::new(openssl_bin())
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
            &pem.display().to_string(),
            "-out",
            &pem.display().to_string(),
        ])
        .output()
        .expect("openssl combined pem");
    assert!(
        out.status.success(),
        "openssl combined: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    pem
}

fn make_ca_and_leaf_cert(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let ca_key = dir.join("ca-key.pem");
    let ca_cert = dir.join("ca-cert.pem");
    let ca_cfg = dir.join("ca.cnf");
    let leaf_key = dir.join("cert-key.pem");
    let leaf_csr = dir.join("cert.csr");
    let leaf_cert = dir.join("cert.pem");
    let ext_cfg = dir.join("leaf-ext.cnf");
    fs::write(
        &ca_cfg,
        "[req]\n\
         distinguished_name = dn\n\
         x509_extensions = v3_ca\n\
         prompt = no\n\
         [dn]\n\
         CN = Graft Test CA\n\
         [v3_ca]\n\
         basicConstraints = critical,CA:TRUE\n\
         keyUsage = critical,keyCertSign,cRLSign\n\
         subjectKeyIdentifier = hash\n",
    )
    .expect("write ca cnf");
    fs::write(
        &ext_cfg,
        "basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName=IP:127.0.0.1,DNS:localhost\n",
    )
    .expect("write leaf ext cnf");
    let ca = Command::new(openssl_bin())
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-config",
            &ca_cfg.display().to_string(),
            "-keyout",
            &ca_key.display().to_string(),
            "-out",
            &ca_cert.display().to_string(),
        ])
        .output()
        .expect("openssl test ca");
    assert_ok(&ca, "openssl test ca");
    let csr = Command::new(openssl_bin())
        .args([
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
            &leaf_key.display().to_string(),
            "-out",
            &leaf_csr.display().to_string(),
        ])
        .output()
        .expect("openssl leaf csr");
    assert_ok(&csr, "openssl leaf csr");
    let sign = Command::new(openssl_bin())
        .args([
            "x509",
            "-req",
            "-in",
            &leaf_csr.display().to_string(),
            "-CA",
            &ca_cert.display().to_string(),
            "-CAkey",
            &ca_key.display().to_string(),
            "-CAcreateserial",
            "-days",
            "1",
            "-extfile",
            &ext_cfg.display().to_string(),
            "-out",
            &leaf_cert.display().to_string(),
        ])
        .output()
        .expect("openssl sign leaf");
    assert_ok(&sign, "openssl sign leaf");
    (ca_cert, leaf_cert, leaf_key)
}

fn make_cert_key(dir: &Path) -> (PathBuf, PathBuf) {
    let cert = dir.join("cert.pem");
    let key = dir.join("key.pem");
    let out = Command::new(openssl_bin())
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=127.0.0.1",
            "-keyout",
            &key.display().to_string(),
            "-out",
            &cert.display().to_string(),
        ])
        .output()
        .expect("openssl cert/key");
    assert!(
        out.status.success(),
        "openssl cert/key: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    (cert, key)
}

/// Pin C locale so git/graft-git/graft output is never localized by host LANG/LC_*.
fn pin_c_locale(cmd: &mut Command) {
    cmd.env("LC_ALL", "C")
        .env("LANG", "C")
        .env_remove("LANGUAGE");
}

fn run(cmd: &mut Command) -> Output {
    cmd.output().expect("spawn command")
}

fn assert_ok(out: &Output, label: &str) -> String {
    assert!(
        out.status.success(),
        "{label} failed: {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Combined stdout+stderr text (git writes progress/remote messages to stderr).
fn combined(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Real-git wrapper bound to a working directory with deterministic identity.
struct Git {
    cwd: PathBuf,
}

impl Git {
    fn new(cwd: &Path) -> Self {
        Self {
            cwd: cwd.to_path_buf(),
        }
    }
    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(real_git_bin());
        pin_c_locale(&mut c);
        c.current_dir(&self.cwd);
        c.env("GIT_TERMINAL_PROMPT", "0");
        c.env("GIT_AUTHOR_NAME", "AI Agent");
        c.env("GIT_AUTHOR_EMAIL", "agent@example.com");
        c.env("GIT_COMMITTER_NAME", "AI Agent");
        c.env("GIT_COMMITTER_EMAIL", "agent@example.com");
        c.args(args);
        c
    }
    fn ok(&self, args: &[&str], label: &str) -> String {
        assert_ok(&run(&mut self.command(args)), label)
    }
    fn output(&self, args: &[&str]) -> Output {
        run(&mut self.command(args))
    }
}

// ---------------------------------------------------------------------------
// HTTPS curl/JSON helpers
// ---------------------------------------------------------------------------

fn curl_status_body(
    url: &str,
    method: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut args: Vec<String> = vec![
        "-k".into(),
        "-sS".into(),
        "-X".into(),
        method.into(),
        "-w".into(),
        "\n__STATUS__%{http_code}".into(),
    ];
    if let Some(t) = token {
        args.push("-H".into());
        args.push(format!("Authorization: Bearer {t}"));
    }
    if let Some(b) = body {
        args.push("-H".into());
        args.push("Content-Type: application/json".into());
        args.push("--data".into());
        args.push(b.to_string());
    }
    args.push(url.to_string());
    let out = Command::new(curl_bin()).args(&args).output().expect("curl");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let marker = "__STATUS__";
    let (payload, status) = match text.rfind(marker) {
        Some(i) => (
            text[..i].to_string(),
            text[i + marker.len()..].trim().parse().unwrap_or(0),
        ),
        None => (text, 0),
    };
    (status, payload)
}

fn https_json(
    port: u16,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<Value>,
) -> (u16, Value) {
    let url = format!("https://127.0.0.1:{port}{path}");
    let body_s = body.map(|v| v.to_string());
    let (status, text) = curl_status_body(&url, method, token, body_s.as_deref());
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value)
}

fn wait_for_file_contains(path: &Path, needle: &str, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Ok(s) = fs::read_to_string(path)
            && s.contains(needle)
        {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

// ===========================================================================
// Test 1 — issue #12: dynamic allowRefInWant + real TLS/ALPN h2 conformance
// ===========================================================================

#[test]
fn test_issue12_allow_ref_in_want_gating_and_http2_conformance() {
    // Pure version matrix (also asserted inside graft-dp unit tests).
    use graft_dp::gitexec::{RefInWantPolicy, ref_in_want_policy_for_git_version};
    assert_eq!(
        ref_in_want_policy_for_git_version("git version 2.52.0"),
        RefInWantPolicy::DisabledForBuggyGit {}
    );
    assert_eq!(
        ref_in_want_policy_for_git_version("git version 2.52.1"),
        RefInWantPolicy::Enabled {}
    );
    assert_eq!(
        ref_in_want_policy_for_git_version("git version 2.53.0"),
        RefInWantPolicy::Enabled {}
    );
    assert_eq!(
        ref_in_want_policy_for_git_version("not a version"),
        RefInWantPolicy::DisabledForBuggyGit {}
    );
    assert_eq!(
        RefInWantPolicy::DisabledForBuggyGit {}.as_git_bool(),
        "false"
    );
    assert_eq!(RefInWantPolicy::Enabled {}.as_git_bool(), "true");

    let scratch = Scratch::new("issue12");
    let root = scratch.path();
    let port = free_port();
    make_combined_pem(root);

    // Build a bare repo under www/repo.git (the /smart prefix is stripped).
    let www = root.join("www");
    fs::create_dir_all(&www).unwrap();
    let bare = www.join("repo.git");
    let mut init_bare = Command::new(real_git_bin());
    pin_c_locale(&mut init_bare);
    init_bare.args(["init", "--bare", "-b", "main", &bare.display().to_string()]);
    assert_ok(&run(&mut init_bare), "git init --bare");

    // Seed one commit and push it into the bare repo.
    let seed = root.join("seed");
    fs::create_dir_all(&seed).unwrap();
    let seed_git = Git::new(&seed);
    seed_git.ok(&["init", "-b", "main"], "seed init");
    fs::write(seed.join("README.md"), b"# link3 h2\n").unwrap();
    seed_git.ok(&["add", "."], "seed add");
    seed_git.ok(&["commit", "-m", "one"], "seed commit");
    let oid = seed_git
        .ok(&["rev-parse", "HEAD"], "seed oid")
        .trim()
        .to_string();
    let mut push = Command::new(real_git_bin());
    pin_c_locale(&mut push);
    push.current_dir(&seed);
    push.args(["push", bare.to_str().unwrap(), "HEAD:main"]);
    assert_ok(&run(&mut push), "seed push");

    // Start the real httpd-compat with -DSSL -DHTTP2.
    let _daemon = CompatGuard::start(root, port, true);
    let base = format!("https://127.0.0.1:{port}");

    // /usr/bin/curl on N252 carries nghttp2 and negotiates real ALPN h2.
    let h2_out = Command::new(curl_bin())
        .args([
            "-k",
            "--http2",
            "-sS",
            "-i",
            &format!("{base}/smart/repo.git/info/refs?service=git-upload-pack"),
        ])
        .output()
        .expect("curl http2");
    let h2_text = String::from_utf8_lossy(&h2_out.stdout).into_owned();
    assert!(
        h2_text.starts_with("HTTP/2 200"),
        "expected HTTP/2 200, got: {h2_text}\nstderr: {}",
        String::from_utf8_lossy(&h2_out.stderr)
    );
    assert!(
        h2_text.contains("# service=git-upload-pack"),
        "missing pkt-line service marker: {h2_text}"
    );
    assert!(
        h2_text.contains(&oid),
        "advertisement must contain commit OID {oid}: {h2_text}"
    );

    // Real git clone over TLS (its curl may fall back to http/1.1 ALPN).
    let clone_dir = root.join("clone");
    let mut clone = Command::new(real_git_bin());
    pin_c_locale(&mut clone);
    clone
        .current_dir(root)
        .env("GIT_SSL_NO_VERIFY", "true")
        .args([
            "-c",
            "http.sslVerify=false",
            "clone",
            "-q",
            &format!("{base}/smart/repo.git"),
            clone_dir.to_str().unwrap(),
        ]);
    assert_ok(&run(&mut clone), "git clone over TLS");
    let clone_git = Git::new(&clone_dir);
    let cloned_oid = clone_git
        .ok(&["rev-parse", "HEAD"], "clone oid")
        .trim()
        .to_string();
    assert_eq!(cloned_oid, oid, "cloned commit must match seed OID");
    assert_eq!(
        fs::read_to_string(clone_dir.join("README.md")).unwrap(),
        "# link3 h2\n"
    );
}

// ===========================================================================
// Test 2 — issue #54: native HTTPS ingress + fail-closed non-loopback auth
// ===========================================================================

#[test]
fn test_issue54_native_tls_and_fail_closed_non_loopback_auth() {
    let graftd = graftd_bin();
    let scratch = Scratch::new("issue54");
    let root = scratch.path();
    let (cert, key) = make_cert_key(root);
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();

    // (a) non-loopback + dev-open + trust-proxy => refused.
    let out_a = Command::new(&graftd)
        .args([
            "--listen",
            "0.0.0.0:0",
            "--auth-mode",
            "dev-open",
            "--trust-proxy",
            "--data-dir",
            &data.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(!out_a.status.success(), "case a must exit non-zero");
    let err_a = String::from_utf8_lossy(&out_a.stderr);
    assert!(
        err_a.contains("requires --auth-mode strict"),
        "case a message: {err_a}"
    );

    // (b) non-loopback + strict + cleartext (no TLS, no trust) => refused.
    let out_b = Command::new(&graftd)
        .args([
            "--listen",
            "0.0.0.0:0",
            "--auth-mode",
            "strict",
            "--data-dir",
            &data.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(!out_b.status.success(), "case b must exit non-zero");
    let err_b = String::from_utf8_lossy(&out_b.stderr);
    assert!(
        err_b.contains("--tls-cert/--tls-key") || err_b.contains("--trust-proxy"),
        "case b message: {err_b}"
    );

    // (c) cert without key => refused.
    let out_c = Command::new(&graftd)
        .args([
            "--listen",
            "127.0.0.1:1",
            "--tls-cert",
            &cert.display().to_string(),
            "--data-dir",
            &data.display().to_string(),
        ])
        .output()
        .unwrap();
    assert!(!out_c.status.success(), "case c must exit non-zero");
    let err_c = String::from_utf8_lossy(&out_c.stderr);
    assert!(
        err_c.contains("--tls-cert requires --tls-key"),
        "case c message: {err_c}"
    );

    // Boot the real all-in-one daemon over native HTTPS.
    let port = free_port();
    let args = vec![
        "--role".to_string(),
        "all-in-one".to_string(),
        "--listen".to_string(),
        format!("127.0.0.1:{port}"),
        "--auth-mode".to_string(),
        "strict".to_string(),
        "--tls-cert".to_string(),
        cert.display().to_string(),
        "--tls-key".to_string(),
        key.display().to_string(),
        "--data-dir".to_string(),
        data.display().to_string(),
    ];
    let _daemon = DaemonGuard::spawn_graftd(&args, &data);
    DaemonGuard::wait_https_health(port, Duration::from_secs(30));

    // (a) REST: health 200, unauth create 401, authed create 201.
    let (hc, hv) = https_json(port, "GET", "/healthz", None, None);
    assert_eq!(hc, 200);
    assert_eq!(hv["role"], "all-in-one");
    let (uc, _) = https_json(
        port,
        "POST",
        "/api/v1/repos",
        None,
        Some(json!({"owner":"sec","name":"tls"})),
    );
    assert_eq!(uc, 401, "unauthenticated repo create must be 401");
    let (cc, cv) = https_json(
        port,
        "POST",
        "/api/v1/repos",
        Some(ADMIN_TOKEN),
        Some(json!({"owner":"sec","name":"tls"})),
    );
    assert_eq!(cc, 201, "authed create must be 201: {cv}");
    assert_eq!(cv["owner"], "sec");
    assert_eq!(cv["name"], "tls");

    // (b) SSE over HTTPS: subscribe in the background, receive a real event.
    let sse_out = root.join("sse.out");
    let sse_file = fs::File::create(&sse_out).unwrap();
    let sse_url = format!("https://127.0.0.1:{port}/api/v1/repos/sec/tls/events");
    let mut sse = Command::new(curl_bin())
        .args([
            "-k",
            "-N",
            "-sS",
            "-H",
            &format!("Authorization: Bearer {ADMIN_TOKEN}"),
            &sse_url,
        ])
        .stdout(Stdio::from(sse_file))
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn SSE curl");
    assert!(
        wait_for_file_contains(&sse_out, ": connected", Duration::from_secs(10)),
        "SSE connected comment missing"
    );
    let (lc, lv) = https_json(
        port,
        "POST",
        "/api/v1/repos/sec/tls/leases",
        Some(ADMIN_TOKEN),
        Some(json!({"scope_kind":"issue","scope_value":"1","ttl_seconds":3600})),
    );
    assert!((200..=201).contains(&lc), "lease acquire: {lc} {lv}");
    assert!(
        wait_for_file_contains(&sse_out, "lease.acquired", Duration::from_secs(15)),
        "SSE did not receive lease.acquired"
    );
    let _ = sse.kill();
    let _ = sse.wait();

    // (c) Smart HTTP Git over native HTTPS: base push + >128KiB chunked push
    // to HEAD:refs/for/main -> proc-receive -> Change #1.
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    let git = Git::new(&work);
    git.ok(&["init", "-b", "main"], "test2 init");
    fs::write(work.join("README.md"), b"tls base\n").unwrap();
    git.ok(&["add", "."], "add");
    git.ok(&["commit", "-m", "base"], "commit base");
    git.ok(&["config", "http.sslVerify", "false"], "ssl config");
    git.ok(
        &[
            "config",
            "http.extraHeader",
            &format!("Authorization: Bearer {ADMIN_TOKEN}"),
        ],
        "auth header config",
    );
    let repo_url = format!("https://127.0.0.1:{port}/sec/tls.git");
    git.ok(&["remote", "add", "origin", &repo_url], "remote add");
    git.ok(&["push", "-u", "origin", "main"], "push main over HTTPS");

    // >128 KiB incompressible payload with a small postBuffer forces chunked.
    let mut big = vec![0u8; 200_000];
    for (i, b) in big.iter_mut().enumerate() {
        *b = ((i * 31 + 7) % 251) as u8;
    }
    fs::write(work.join("big.bin"), &big).unwrap();
    git.ok(&["add", "big.bin"], "add big");
    git.ok(&["commit", "-m", "big payload"], "commit big");
    let push_out = git.output(&[
        "-c",
        "http.postBuffer=65536",
        "push",
        "origin",
        "HEAD:refs/for/main",
    ]);
    assert_ok(&push_out, "chunked push refs/for/main");
    let push_text = combined(&push_out);
    assert!(
        push_text.contains("queued") || push_text.contains("Change"),
        "proc-receive should queue a change: {push_text}"
    );

    let (gc, changes) = https_json(
        port,
        "GET",
        "/api/v1/repos/sec/tls/changes",
        Some(ADMIN_TOKEN),
        None,
    );
    assert_eq!(gc, 200);
    let arr = changes.as_array().expect("changes array");
    assert!(!arr.is_empty(), "expected at least one change");
    assert_eq!(arr[0]["number"].as_i64(), Some(1), "Change #1: {changes}");
}

// ===========================================================================
// Test 3 — full AI-agent seamless drop-in Git command matrix
// ===========================================================================

#[test]
fn test_ai_agent_seamless_dropin_git_workflow() {
    let scratch = Scratch::new("ai-dropin");
    let root = scratch.path();
    let port = free_port();
    let (ca_cert, cert, key) = make_ca_and_leaf_cert(root);
    let data = root.join("data");
    fs::create_dir_all(&data).unwrap();

    let args = vec![
        "--role".to_string(),
        "all-in-one".to_string(),
        "--listen".to_string(),
        format!("127.0.0.1:{port}"),
        "--auth-mode".to_string(),
        "strict".to_string(),
        "--tls-cert".to_string(),
        cert.display().to_string(),
        "--tls-key".to_string(),
        key.display().to_string(),
        "--data-dir".to_string(),
        data.display().to_string(),
    ];
    let _daemon = DaemonGuard::spawn_graftd(&args, &data);
    DaemonGuard::wait_https_health(port, Duration::from_secs(30));

    let (rc, rv) = https_json(
        port,
        "POST",
        "/api/v1/repos",
        Some(ADMIN_TOKEN),
        Some(json!({"owner":"ai","name":"dropin"})),
    );
    assert_eq!(rc, 201, "create ai/dropin: {rv}");

    // Acquire a real lease so the auto-injected lease push option is valid.
    let (lc, lv) = https_json(
        port,
        "POST",
        "/api/v1/repos/ai/dropin/leases",
        Some(ADMIN_TOKEN),
        Some(json!({"scope_kind":"issue","scope_value":"1","ttl_seconds":7200})),
    );
    assert!((200..=201).contains(&lc), "lease: {lc} {lv}");
    let lease_id = lv["id"].as_str().unwrap_or("e2e-lease").to_string();

    // Build the git-overlay: `git` -> compiled graft-git, prepended to PATH.
    let overlay = root.join("git-overlay");
    fs::create_dir_all(&overlay).unwrap();
    let overlay_git = overlay.join("git");
    #[cfg(unix)]
    std::os::unix::fs::symlink(graft_git_bin(), &overlay_git).expect("symlink git -> graft-git");

    let real_dir = real_git_bin()
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/usr/bin"));
    let existing_path = std::env::var("PATH").unwrap_or_default();
    let overlay_path = format!(
        "{}:{}:{}",
        overlay.display(),
        real_dir.display(),
        existing_path
    );

    let agent_env: Vec<(String, String)> = vec![
        ("PATH".to_string(), overlay_path),
        (
            "GRAFT_REAL_GIT".to_string(),
            real_git_bin().display().to_string(),
        ),
        ("GRAFT_BIN".to_string(), graft_bin().display().to_string()),
        (
            "GRAFT_GIT_BIN".to_string(),
            graft_git_bin().display().to_string(),
        ),
        (
            "GRAFT_SERVER".to_string(),
            format!("https://127.0.0.1:{port}"),
        ),
        ("GRAFT_TOKEN".to_string(), ADMIN_TOKEN.to_string()),
        ("GRAFT_LEASE_ID".to_string(), lease_id.clone()),
        ("GRAFT_AGENT_ID".to_string(), "ai-agent-e2e".to_string()),
        ("GRAFT_SESSION_ID".to_string(), "session-e2e".to_string()),
        ("GIT_SSL_NO_VERIFY".to_string(), "true".to_string()),
    ];

    // `git --version` through the overlay must match real git verbatim.
    let mut overlay_ver_cmd = Command::new("git");
    overlay_ver_cmd
        .current_dir(root)
        .envs(agent_env.iter().cloned())
        .arg("--version");
    pin_c_locale(&mut overlay_ver_cmd);
    let overlay_ver = overlay_ver_cmd.output().unwrap();
    assert_ok(&overlay_ver, "overlay git --version");
    let mut real_ver_cmd = Command::new(real_git_bin());
    real_ver_cmd.arg("--version");
    pin_c_locale(&mut real_ver_cmd);
    let real_ver = real_ver_cmd.output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&overlay_ver.stdout).trim(),
        String::from_utf8_lossy(&real_ver.stdout).trim(),
        "overlay git --version must match real git verbatim"
    );

    // `graft-git --graft-version`.
    let mut gv_cmd = Command::new(graft_git_bin());
    gv_cmd.arg("--graft-version");
    pin_c_locale(&mut gv_cmd);
    let gv = gv_cmd.output().unwrap();
    let gv_text = assert_ok(&gv, "graft-git --graft-version");
    assert!(gv_text.contains("graft-git"), "{gv_text}");

    // Exercise the everyday matrix inside one work repository.
    let work = root.join("work");
    fs::create_dir_all(&work).unwrap();
    // Git uses the overlay PATH + env by wrapping commands manually below.
    let agent = |args: &[&str]| -> Command {
        let mut c = Command::new("git");
        c.current_dir(&work);
        c.envs(agent_env.iter().cloned());
        pin_c_locale(&mut c);
        c.env("GIT_TERMINAL_PROMPT", "0");
        c.env("GIT_AUTHOR_NAME", "AI Agent");
        c.env("GIT_AUTHOR_EMAIL", "agent@example.com");
        c.env("GIT_COMMITTER_NAME", "AI Agent");
        c.env("GIT_COMMITTER_EMAIL", "agent@example.com");
        c.args(args);
        c
    };
    let agent_ok =
        |args: &[&str], label: &str| -> String { assert_ok(&run(&mut agent(args)), label) };

    agent_ok(&["init", "-b", "main"], "git init");
    fs::write(work.join("README.md"), b"# AI dropin\n").unwrap();
    agent_ok(&["add", "."], "git add");
    agent_ok(&["commit", "-m", "base"], "git commit");
    let base_oid = agent_ok(&["rev-parse", "HEAD"], "rev-parse")
        .trim()
        .to_string();

    // status / diff / log / branch / rev-parse / show-ref.
    agent_ok(&["status", "--short"], "status");
    agent_ok(&["branch", "feature"], "branch");
    agent_ok(&["switch", "feature"], "switch feature");
    fs::write(work.join("feature.txt"), b"feature work\n").unwrap();
    agent_ok(&["add", "feature.txt"], "add feature");
    agent_ok(&["commit", "-m", "feature"], "commit feature");
    agent_ok(&["rev-parse", "HEAD"], "feature oid");
    agent_ok(&["switch", "main"], "switch main");
    agent_ok(&["checkout", "main"], "checkout main");
    agent_ok(&["merge", "feature"], "merge feature");
    agent_ok(&["log", "--oneline"], "log");
    agent_ok(&["show-ref"], "show-ref");
    assert!(agent_ok(&["rev-parse", "HEAD"], "rev-parse head").trim() != base_oid);

    // diff on a real modification.
    fs::write(work.join("README.md"), b"# AI dropin\nchanged\n").unwrap();
    let diff = agent_ok(&["diff"], "diff");
    assert!(diff.contains("changed"), "diff should show the change");
    agent_ok(&["restore", "README.md"], "restore");

    // stash push / pop.
    fs::write(work.join("stash.txt"), b"stash me\n").unwrap();
    agent_ok(&["add", "stash.txt"], "add stash file");
    agent_ok(&["stash", "push", "-m", "wip"], "stash push");
    agent_ok(&["stash", "pop"], "stash pop");

    // worktree add / remove (a new branch so main stays checked out).
    agent_ok(
        &["worktree", "add", "../wt", "-b", "wt-branch", "main"],
        "worktree add",
    );
    assert!(root.join("wt").is_dir());
    agent_ok(&["worktree", "remove", "../wt"], "worktree remove");

    // rebase: replay a side commit onto an advanced main.
    agent_ok(&["switch", "-c", "rb"], "switch -c rb");
    fs::write(work.join("rb.txt"), b"rebase me\n").unwrap();
    agent_ok(&["add", "rb.txt"], "add rb");
    agent_ok(&["commit", "-m", "rb commit"], "rb commit");
    agent_ok(&["switch", "main"], "switch main 2");
    fs::write(work.join("main2.txt"), b"main advance\n").unwrap();
    agent_ok(&["add", "main2.txt"], "add main2");
    agent_ok(&["commit", "-m", "main advance"], "main advance commit");
    agent_ok(&["switch", "rb"], "switch rb");
    agent_ok(&["rebase", "main"], "rebase onto main");
    agent_ok(&["switch", "main"], "switch main 3");

    // cherry-pick a dedicated commit.
    agent_ok(&["switch", "-c", "cp", base_oid.as_str()], "cp branch");
    fs::write(work.join("cp.txt"), b"cherry pick me\n").unwrap();
    agent_ok(&["add", "cp.txt"], "add cp");
    agent_ok(&["commit", "-m", "cp commit"], "cp commit");
    let cp_oid = agent_ok(&["rev-parse", "HEAD"], "cp oid")
        .trim()
        .to_string();
    agent_ok(&["switch", "main"], "switch main cp");
    agent_ok(&["cherry-pick", cp_oid.as_str()], "cherry-pick");

    // tag.
    agent_ok(&["tag", "v1"], "tag");
    let tags = agent_ok(&["tag", "-l"], "tag list");
    assert!(tags.contains("v1"));

    // bundle create / verify.
    let bundle = root.join("ai.bundle");
    agent_ok(
        &["bundle", "create", bundle.to_str().unwrap(), "main"],
        "bundle create",
    );
    let verify = agent_ok(
        &["bundle", "verify", bundle.to_str().unwrap()],
        "bundle verify",
    );
    assert!(verify.contains("The bundle records a complete history") || verify.contains("ok"));

    // Remote wiring over native HTTPS with auth + self-signed cert.
    let repo_url = format!("https://127.0.0.1:{port}/ai/dropin.git");
    agent_ok(&["config", "http.sslVerify", "false"], "cfg ssl");
    agent_ok(
        &[
            "config",
            "http.extraHeader",
            &format!("Authorization: Bearer {ADMIN_TOKEN}"),
        ],
        "cfg auth",
    );
    agent_ok(&["remote", "add", "origin", &repo_url], "remote add");
    agent_ok(&["push", "-u", "origin", "main"], "push main");
    agent_ok(&["fetch", "origin"], "fetch");
    agent_ok(&["pull", "origin", "main"], "pull");
    let ls = agent_ok(&["ls-remote", "origin"], "ls-remote");
    assert!(ls.contains("refs/heads/main"), "ls-remote main: {ls}");

    // git archive --remote over HTTPS.
    let archive_out = run(&mut agent(&["archive", "--remote", &repo_url, "main"]));
    assert_ok(&archive_out, "git archive --remote");
    let tar = archive_out.stdout;
    assert!(tar.len() > 512, "archive tar too small: {}", tar.len());
    // ustar magic at offset 257.
    assert_eq!(
        &tar[257..262],
        b"ustar",
        "archive is not ustar: {:?}",
        &tar[257..262]
    );

    // The required refs/for push with GRAFT_SERVER + GRAFT_LEASE_ID injected.
    fs::write(work.join("agent-push.txt"), b"ai agent push\n").unwrap();
    agent_ok(&["add", "agent-push.txt"], "add agent push");
    agent_ok(&["commit", "-m", "ai agent change"], "agent commit");
    let push_out = run(&mut agent(&["push", "origin", "HEAD:refs/for/main"]));
    assert_ok(&push_out, "agent refs/for push");
    let push_text = combined(&push_out);
    assert!(
        push_text.contains("queued") || push_text.contains("Change"),
        "agent push should create a change: {push_text}"
    );
    let (gc, changes) = https_json(
        port,
        "GET",
        "/api/v1/repos/ai/dropin/changes",
        Some(ADMIN_TOKEN),
        None,
    );
    assert_eq!(gc, 200);
    assert!(!changes.as_array().unwrap().is_empty(), "change recorded");

    // `git -C <subdir> graft radar` and `graft metrics` through native HTTPS
    // (rustls + ring) using the test CA certificate via SSL_CERT_FILE.
    let sub = work.join("sub");
    fs::create_dir_all(&sub).unwrap();
    let mut radar_cmd = agent(&["-C", "sub", "graft", "radar"]);
    radar_cmd.env("GRAFT_SERVER", format!("https://127.0.0.1:{port}"));
    radar_cmd.env("SSL_CERT_FILE", &ca_cert);
    let radar = run(&mut radar_cmd);
    let radar_text = assert_ok(&radar, "git -C sub graft radar over HTTPS");
    assert!(
        !radar_text.trim().is_empty(),
        "radar should print something"
    );

    let mut metrics_cmd = Command::new(graft_bin());
    pin_c_locale(&mut metrics_cmd);
    metrics_cmd
        .args(["metrics", "--json"])
        .env("GRAFT_SERVER", format!("https://127.0.0.1:{port}"))
        .env("GRAFT_TOKEN", ADMIN_TOKEN)
        .env("SSL_CERT_FILE", &ca_cert);
    let metrics_out = run(&mut metrics_cmd);
    let metrics_text = assert_ok(&metrics_out, "graft metrics --json over HTTPS");
    let metrics_val: Value = serde_json::from_str(&metrics_text).expect("valid metrics json");
    assert_eq!(metrics_val["role"].as_str(), Some("all-in-one"));
}
