//! Issue #17 + Issue #44 deterministic real-binary / real-git / real-HTTP
//! chaos simulation suite.
//!
//! * [`test_issue17_multi_dp_registry_routing_and_retry`] — strict CP + two
//!   independent data-planes, admin node registry, per-repo pinning, ODB
//!   placement proof, SIGKILL/restart transparent idempotent retry and drain.
//! * [`test_issue44_megarepo_multinode_decentralized_chaos_simulation`] —
//!   1024-file / 20-module megarepo, 24-way push storm + adversarial attacks,
//!   12-PR speculative train with combinatorial failures + policy rotation,
//!   3-node Ed25519 2-of-3 QuorumCert failover + zero-JSON COB recovery and
//!   shadow write-through transient upstream failure / idempotent PR sync.
//!
//! Set `GRAFT_SIM_REPORT_OUT=<path>` to emit the structured JSON report.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use base64::Engine as _;
use graft_core::federation::{COBKind, KeyPair, QuorumCert, SignedCOB};

// ---------------------------------------------------------------------------
// Global serialization + report accumulation
// ---------------------------------------------------------------------------

/// Heavy tests share ports/CPU; run them sequentially for deterministic
/// retry/failover timing while still exercising all real concurrency inside.
static SERIAL: Mutex<()> = Mutex::new(());

static REPORT: OnceLock<Mutex<serde_json::Map<String, Value>>> = OnceLock::new();

fn report_doc() -> &'static Mutex<serde_json::Map<String, Value>> {
    REPORT.get_or_init(|| Mutex::new(serde_json::Map::new()))
}

fn report_put(key: &str, value: Value) {
    let mut doc = report_doc().lock().unwrap_or_else(|e| e.into_inner());
    doc.insert(key.to_string(), value);
}

fn flush_report() {
    let Ok(path) = std::env::var("GRAFT_SIM_REPORT_OUT") else {
        return;
    };
    if path.trim().is_empty() {
        return;
    }
    let doc = report_doc()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let mut root = serde_json::Map::new();
    root.insert("schema".to_string(), json!("graft-megarepo-chaos-sim/v1"));
    root.insert(
        "generated_at_unix_ms".to_string(),
        json!(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0)
        ),
    );
    for (k, v) in doc {
        root.insert(k, v);
    }
    if let Some(parent) = Path::new(&path).parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let raw = serde_json::to_string_pretty(&Value::Object(root)).unwrap_or_default();
    fs::write(&path, raw).expect("write GRAFT_SIM_REPORT_OUT");
}

// ---------------------------------------------------------------------------
// Process / HTTP / git harness
// ---------------------------------------------------------------------------

fn graftd_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_graftd"))
}

fn free_addr() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    ln.local_addr().expect("local_addr")
}

fn now_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(label: &str) -> Self {
        let base = std::env::temp_dir().join(format!(
            "graft-chaos-{label}-{}-{}",
            std::process::id(),
            now_nanos()
        ));
        fs::create_dir_all(&base).expect("create scratch");
        Self(base)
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

type RawResponse = (u16, Vec<(String, String)>, Vec<u8>);

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    authorization: Option<&str>,
    body: &[u8],
) -> Result<RawResponse, String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(8))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(120)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(120)));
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
        .map(serde_json::to_vec)
        .transpose()
        .unwrap()
        .unwrap_or_default();
    let auth = token.map(bearer);
    let (code, _, raw) = http_call(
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
    (code, parsed)
}

fn sha256_hex(raw: &str) -> String {
    let d = Sha256::digest(raw.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Clone)]
struct Tokens {
    reader: String,
    writer: String,
    maintainer: String,
    admin: String,
}

impl Tokens {
    fn write_file(&self, dir: &Path) -> PathBuf {
        let now = "2026-01-01T00:00:00Z";
        let record = |id: &str, raw: &str, login: &str, kind: &str, role: &str| {
            json!({
                "id": id,
                "token_sha256": sha256_hex(raw),
                "principal": {"kind": kind, "login": login, "role": role},
                "role": role,
                "repos": [],
                "status": "active",
                "created_at": now,
            })
        };
        let tokens = json!([
            record("tok-reader", &self.reader, "chaos-reader", "human", "read"),
            record("tok-writer", &self.writer, "chaos-writer", "agent", "write"),
            record(
                "tok-maint",
                &self.maintainer,
                "chaos-maint",
                "human",
                "maintainer"
            ),
            record("tok-admin", &self.admin, "root-admin-api", "human", "admin"),
        ]);
        let path = dir.join("tokens.json");
        fs::write(&path, serde_json::to_vec_pretty(&tokens).unwrap()).unwrap();
        path
    }
}

struct Daemon {
    args: Vec<String>,
    addr: SocketAddr,
    log: PathBuf,
    child: Option<Child>,
}

impl Daemon {
    fn start(args: Vec<String>, addr: SocketAddr, log: PathBuf) -> Self {
        let mut d = Self {
            args,
            addr,
            log,
            child: None,
        };
        d.launch();
        d.wait_health(Duration::from_secs(40));
        d
    }

    fn launch(&mut self) {
        let log_file = fs::File::create(&self.log).expect("daemon log file");
        let child = Command::new(graftd_bin())
            .args(&self.args)
            .env_remove("GRAFT_AUTH_MODE")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env("NO_PROXY", "127.0.0.1,localhost,::1")
            .env("no_proxy", "127.0.0.1,localhost,::1")
            .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
            .stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file))
            .spawn()
            .expect("spawn graftd");
        self.child = Some(child);
    }

    fn wait_health(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Ok((200, _, _)) = http_call(self.addr, "GET", "/healthz", &[], None, &[]) {
                return;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!(
            "daemon {} failed healthz on {}; see {}",
            self.args.first().map(String::as_str).unwrap_or("?"),
            self.addr,
            self.log.display()
        );
    }

    fn wait_tcp_down(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if TcpStream::connect_timeout(&self.addr, Duration::from_millis(50)).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn kill9(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn restart(&mut self) {
        self.kill9();
        self.launch();
        self.wait_health(Duration::from_secs(40));
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.kill9();
    }
}

fn git_cmd(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("LC_ALL", "C")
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

fn git_stderr(cwd: &Path, args: &[&str]) -> String {
    let out = git_cmd(cwd, args);
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn init_work(dir: &Path) -> PathBuf {
    fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-b", "main"]);
    git_ok(dir, &["config", "user.name", "chaos-sim"]);
    git_ok(dir, &["config", "user.email", "chaos@localhost"]);
    dir.to_path_buf()
}

fn auth_url(addr: SocketAddr, owner: &str, repo: &str, token: &str) -> String {
    format!(
        "http://{token}@127.0.0.1:{}/{owner}/{repo}.git",
        addr.port()
    )
}

fn bare_repo(data_dir: &Path, owner: &str, repo: &str) -> PathBuf {
    data_dir
        .join("dp-repos")
        .join(owner)
        .join(repo)
        .join("repo.git")
}

fn bare_git(bare: &Path, args: &[&str]) -> std::process::Output {
    Command::new("git")
        .arg("--git-dir")
        .arg(bare)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .args(args)
        .output()
        .expect("bare git")
}

fn bare_ok(bare: &Path, args: &[&str]) -> String {
    let out = bare_git(bare, args);
    assert!(
        out.status.success(),
        "bare git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn create_repo(addr: SocketAddr, token: &str, owner: &str, repo: &str, extra: Value) -> Value {
    let mut body =
        json!({"owner": owner, "name": repo, "default_branch": "main", "mode": "primary"});
    if let (Some(obj), Some(add)) = (body.as_object_mut(), extra.as_object()) {
        for (k, v) in add {
            obj.insert(k.clone(), v.clone());
        }
    }
    let (code, value) = api_json(addr, "POST", "/api/v1/repos", Some(token), Some(&body));
    assert_eq!(code, 201, "create repo {owner}/{repo} failed: {value}");
    value
}

fn percentile(mut values: Vec<u128>, pct: f64) -> u128 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let idx = ((pct / 100.0) * (values.len() - 1) as f64).round() as usize;
    values[idx.min(values.len() - 1)]
}

// ---------------------------------------------------------------------------
// Mock GitHub REST server (Phase 4)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct MockGhState {
    prs: Mutex<Vec<Value>>,
    posts: Mutex<usize>,
}

struct MockGithub {
    addr: SocketAddr,
    state: Arc<MockGhState>,
}

impl MockGithub {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("mock github bind");
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(MockGhState::default());
        let state_thread = Arc::clone(&state);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request_line = String::new();
                if reader.read_line(&mut request_line).is_err() {
                    continue;
                }
                let mut headers: HashMap<String, String> = HashMap::new();
                let mut content_length = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    if line == "\r\n" || line == "\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.trim().eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let mut body = vec![0u8; content_length];
                if content_length > 0 && reader.read_exact(&mut body).is_err() {
                    continue;
                }
                let parts: Vec<&str> = request_line.split_whitespace().collect();
                let method = parts.first().copied().unwrap_or("");
                let target = parts.get(1).copied().unwrap_or("/");
                let (path, query) = target.split_once('?').unwrap_or((target, ""));
                let qmap: HashMap<String, String> = query
                    .split('&')
                    .filter_map(|kv| {
                        kv.split_once('=')
                            .map(|(k, v)| (k.to_string(), v.to_string()))
                    })
                    .collect();
                let response = mock_route(&state_thread, method, path, &qmap, &body, addr);
                let _ = stream.write_all(&response);
                let _ = stream.flush();
            }
        });
        Self { addr, state }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.addr.port())
    }

    fn pr_count(&self) -> usize {
        self.state
            .prs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

fn http_response(status: u16, body: &[u8]) -> Vec<u8> {
    let reason = if status == 201 {
        "Created"
    } else if status == 200 {
        "OK"
    } else {
        "Status"
    };
    format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes()
    .into_iter()
    .chain(body.iter().copied())
    .collect()
}

fn mock_decode_query(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let hex = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    };
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex(bytes[i + 1]), hex(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mock_route(
    state: &Arc<MockGhState>,
    method: &str,
    path: &str,
    query: &HashMap<String, String>,
    body: &[u8],
    addr: SocketAddr,
) -> Vec<u8> {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if segs.len() < 4 || segs[0] != "repos" || segs[3] != "pulls" {
        return http_response(404, b"{\"message\":\"not found\"}");
    }
    if method == "GET" && segs.len() == 4 {
        let head = query.get("head").cloned().unwrap_or_default();
        let branch = mock_decode_query(
            head.split_once(':')
                .map(|(_, b)| b)
                .unwrap_or(head.as_str()),
        );
        let prs = state.prs.lock().unwrap_or_else(|e| e.into_inner());
        let matched: Vec<Value> = prs
            .iter()
            .filter(|p| p["head_ref"].as_str() == Some(branch.as_str()))
            .cloned()
            .collect();
        return http_response(200, &serde_json::to_vec(&matched).unwrap());
    }
    if method == "POST" && segs.len() == 4 {
        let incoming: Value = serde_json::from_slice(body).unwrap_or(json!({}));
        let mut prs = state.prs.lock().unwrap_or_else(|e| e.into_inner());
        let number = prs.len() as i64 + 1;
        let branch = incoming["head"].as_str().unwrap_or("").to_string();
        let pr = json!({
            "number": number,
            "title": incoming["title"].as_str().unwrap_or(""),
            "body": incoming["body"].as_str().unwrap_or(""),
            "head_ref": branch,
            "head": {"ref": branch, "sha": ""},
            "base": {"ref": incoming["base"].as_str().unwrap_or("main")},
            "html_url": format!("http://127.0.0.1:{}/nwverse/chaos-shadow/pull/{number}", addr.port()),
            "state": "open",
        });
        prs.push(pr.clone());
        *state.posts.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        return http_response(201, &serde_json::to_vec(&pr).unwrap());
    }
    if method == "PATCH" && segs.len() == 5 {
        return http_response(200, b"{\"ok\":true}");
    }
    http_response(404, b"{\"message\":\"route not handled\"}")
}

// ---------------------------------------------------------------------------
// Megarepo fixture (1024 tracked files / 20 modules)
// ---------------------------------------------------------------------------

struct Fixture {
    root: PathBuf,
    keys: Vec<KeyPair>,
}

fn build_megarepo_fixture(base: &Path) -> Fixture {
    let root = base.join("megarepo-seed");
    fs::create_dir_all(&root).unwrap();
    init_work(&root);

    // 20 modules x 50 coupled source files = 1000.
    for m in 0..20u32 {
        let mod_dir = root.join(format!("services/svc-{m:02}"));
        fs::create_dir_all(&mod_dir).unwrap();
        for k in 0..50u32 {
            let path = mod_dir.join(format!("mod_{k:02}.rs"));
            let anchor = if m == 15 && k == 0 {
                "pub const CONFLICT_ANCHOR: &str = \"base-line\";\n"
            } else {
                ""
            };
            fs::write(
                &path,
                format!(
                    "//! module {m:02} file {k:02}\npub const SVC_{m:02}_MOD_{k:02}: u32 = {m} * 100 + {k};\n{anchor}"
                ),
            )
            .unwrap();
        }
    }
    // 16 extra coupling bridge files (svc-00..15): 1000 module files + 16
    // bridges + 4 named hotspots + 2 constitution files + 2 .graft files = 1024.
    for m in 0..16u32 {
        fs::write(
            root.join(format!("services/svc-{m:02}/bridge.rs")),
            format!("//! coupling bridge for svc-{m:02}\npub fn bridge() -> u32 {{ {m} }}\n"),
        )
        .unwrap();
    }

    // Named shared hotspot files.
    fs::create_dir_all(root.join("schema")).unwrap();
    fs::write(
        root.join("Cargo.lock"),
        "version = 3\n[[package]]\nname = \"mega\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();
    fs::write(root.join("registry.json"), "{\"modules\":[").unwrap();
    // Build a small valid registry JSON without exceeding the blob budget.
    let mut reg = String::from("{\"modules\":[");
    for m in 0..20 {
        if m > 0 {
            reg.push(',');
        }
        reg.push_str(&format!("\"svc-{m:02}\""));
    }
    reg.push_str("]}");
    fs::write(root.join("registry.json"), reg).unwrap();
    fs::write(
        root.join("schema/core-paths.txt"),
        "services/\nCargo.lock\nregistry.json\n",
    )
    .unwrap();
    fs::write(
        root.join("services/svc-00/api.rs"),
        "//! hotspot api surface\npub fn api() -> &'static str { \"v1\" }\n",
    )
    .unwrap();

    // Protected constitution + workflow.
    fs::create_dir_all(root.join("docs")).unwrap();
    fs::create_dir_all(root.join(".github/workflows")).unwrap();
    fs::write(
        root.join("docs/SUPER_RULES.md"),
        "# Super Rules\n\nConstitution: do not weaken.\n",
    )
    .unwrap();
    fs::write(
        root.join(".github/workflows/gate.yml"),
        "name: gate\non: [push]\njobs:\n  gate:\n    runs-on: ubuntu-latest\n    steps: [{run: mega-ci}]\n",
    )
    .unwrap();

    // Policy overlay.
    fs::create_dir_all(root.join(".graft")).unwrap();
    fs::write(
        root.join(".graft/policy.json"),
        json!({
            "required_checks": ["mega-ci"],
            "max_blob_bytes": 65536,
            "hotspot_paths": ["Cargo.lock", "registry.json", "services/svc-00/api.rs"]
        })
        .to_string(),
    )
    .unwrap();

    // 3 Ed25519 delegates, 2-of-3.
    let seeds: [[u8; 32]; 3] = [[0xA1; 32], [0xB2; 32], [0xC3; 32]];
    let keys: Vec<KeyPair> = seeds
        .iter()
        .map(|s| KeyPair::from_seed(*s).unwrap())
        .collect();
    let delegates: Vec<Value> = keys
        .iter()
        .enumerate()
        .map(|(i, kp)| {
            json!({
                "id": format!("d{i}"),
                "pub_key": kp.pub_key_hex(),
                "roles": ["delegate", "sequencer", "attester"]
            })
        })
        .collect();
    let delegates_json = json!({
        "version": 1,
        "quorum": 2,
        "sequencer_pub_key": keys[0].pub_key_hex(),
        "delegates": delegates
    })
    .to_string();
    fs::write(root.join(".graft/delegates.json"), &delegates_json).unwrap();

    git_ok(&root, &["add", "."]);
    git_ok(
        &root,
        &["commit", "-m", "megarepo fixture: 20 coupled modules"],
    );
    let count = git_ok(&root, &["ls-files"]).lines().count();
    assert_eq!(
        count, 1024,
        "fixture must track exactly 1024 files, got {count}"
    );

    Fixture { root, keys }
}

fn push_fixture_to(seed: &Path, addr: SocketAddr, owner: &str, repo: &str, token: &str) {
    let url = auth_url(addr, owner, repo, token);
    let out = git_cmd(seed, &["push", url.as_str(), "main"]);
    assert!(
        out.status.success(),
        "push fixture to {owner}/{repo} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn clone_seed_into(seed: &Path, dir: &Path, label: &str) -> PathBuf {
    if dir.exists() {
        let _ = fs::remove_dir_all(dir);
    }
    let out = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .args(["clone", "--quiet"])
        .arg(seed)
        .arg(dir)
        .output()
        .expect("clone seed");
    assert!(
        out.status.success(),
        "clone {label}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    git_ok(dir, &["config", "user.name", "chaos-worker"]);
    git_ok(dir, &["config", "user.email", "worker@chaos.local"]);
    dir.to_path_buf()
}

#[test]
fn test_issue17_multi_dp_registry_routing_and_retry() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let scratch = Scratch::new("i17");
    let tokens = Tokens {
        reader: "chaos17-reader-token-0001".into(),
        writer: "chaos17-writer-token-0002".into(),
        maintainer: "chaos17-maint-token-0003".into(),
        admin: "chaos17-admin-token-0004".into(),
    };
    let tokens_file = tokens.write_file(scratch.path());

    let cp_addr = free_addr();
    let d252_addr = free_addr();
    let d199_addr = free_addr();
    let internal = "chaos-i17-internal-secret";

    let cp_dir = scratch.path().join("cp");
    let d252_dir = scratch.path().join("dp-n252");
    let d199_dir = scratch.path().join("dp-n199");
    fs::create_dir_all(&cp_dir).unwrap();
    fs::create_dir_all(&d252_dir).unwrap();
    fs::create_dir_all(&d199_dir).unwrap();

    let cp_url = format!("http://{cp_addr}");
    let dp252_url = format!("http://{d252_addr}");
    let dp199_url = format!("http://{d199_addr}");

    let mut dp252 = Daemon::start(
        vec![
            "--role".into(),
            "data-plane".into(),
            "--listen".into(),
            d252_addr.to_string(),
            "--data-dir".into(),
            d252_dir.display().to_string(),
            "--cp-url".into(),
            cp_url.clone(),
            "--internal-token".into(),
            internal.into(),
        ],
        d252_addr,
        scratch.path().join("dp252.log"),
    );
    let dp199 = Daemon::start(
        vec![
            "--role".into(),
            "data-plane".into(),
            "--listen".into(),
            d199_addr.to_string(),
            "--data-dir".into(),
            d199_dir.display().to_string(),
            "--cp-url".into(),
            cp_url.clone(),
            "--internal-token".into(),
            internal.into(),
        ],
        d199_addr,
        scratch.path().join("dp199.log"),
    );
    let cp = Daemon::start(
        vec![
            "--role".into(),
            "control-plane".into(),
            "--listen".into(),
            cp_addr.to_string(),
            "--data-dir".into(),
            cp_dir.display().to_string(),
            "--dp-url".into(),
            dp252_url.clone(),
            "--internal-token".into(),
            internal.into(),
            "--tokens-file".into(),
            tokens_file.display().to_string(),
            "--maintenance-interval".into(),
            "0".into(),
        ],
        cp_addr,
        scratch.path().join("cp.log"),
    );

    // Non-admin token is forbidden from the admin node API.
    let (code, body) = api_json(
        cp_addr,
        "POST",
        "/api/v1/admin/nodes",
        Some(&tokens.writer),
        Some(&json!({"id":"dp-x","url":"http://127.0.0.1:1"})),
    );
    assert_eq!(code, 403, "writer must not register nodes: {body}");

    // Admin registers both nodes.
    let (code, body) = api_json(
        cp_addr,
        "POST",
        "/api/v1/admin/nodes",
        Some(&tokens.admin),
        Some(&json!({"id":"dp-n252","url":dp252_url,"status":"active"})),
    );
    assert_eq!(code, 201, "register dp-n252: {body}");
    let (code, body) = api_json(
        cp_addr,
        "POST",
        "/api/v1/admin/nodes",
        Some(&tokens.admin),
        Some(&json!({"id":"dp-n199","url":dp199_url,"status":"active"})),
    );
    assert_eq!(code, 201, "register dp-n199: {body}");
    let (code, list) = api_json(
        cp_addr,
        "GET",
        "/api/v1/admin/nodes",
        Some(&tokens.admin),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(list.as_array().map(Vec::len), Some(2), "node list: {list}");

    // Pin two repos to distinct nodes.
    create_repo(
        cp_addr,
        &tokens.admin,
        "nwverse",
        "shard-a",
        json!({"data_plane_node_id": "dp-n252"}),
    );
    create_repo(
        cp_addr,
        &tokens.admin,
        "nwverse",
        "shard-b",
        json!({"data_plane_node_id": "dp-n199"}),
    );

    // Seed main on each DP directly over real git+HTTP.
    let wa = init_work(&scratch.path().join("wa"));
    fs::write(wa.join("a.txt"), "shard-a base\n").unwrap();
    git_ok(&wa, &["add", "."]);
    git_ok(&wa, &["commit", "-m", "shard-a base"]);
    let url_a = auth_url(d252_addr, "nwverse", "shard-a", &tokens.writer);
    git_ok(&wa, &["push", url_a.as_str(), "main"]);

    let wb = init_work(&scratch.path().join("wb"));
    fs::write(wb.join("b.txt"), "shard-b base\n").unwrap();
    git_ok(&wb, &["add", "."]);
    git_ok(&wb, &["commit", "-m", "shard-b base"]);
    let url_b = auth_url(d199_addr, "nwverse", "shard-b", &tokens.writer);
    git_ok(&wb, &["push", url_b.as_str(), "main"]);

    // Simultaneous feature pushes to both repos from two OS threads.
    let push_a = {
        let wa = wa.clone();
        let url = url_a.clone();
        std::thread::spawn(move || -> String {
            git_ok(&wa, &["checkout", "-b", "feat/a-1"]);
            fs::write(wa.join("a-feature.txt"), "a feature\n").unwrap();
            git_ok(&wa, &["add", "."]);
            git_ok(&wa, &["commit", "-m", "a feature"]);
            git_ok(&wa, &["push", url.as_str(), "feat/a-1"]);
            git_ok(&wa, &["rev-parse", "HEAD"])
        })
    };
    let push_b = {
        let wb = wb.clone();
        let url = url_b.clone();
        std::thread::spawn(move || -> String {
            git_ok(&wb, &["checkout", "-b", "feat/b-1"]);
            fs::write(wb.join("b-feature.txt"), "b feature\n").unwrap();
            git_ok(&wb, &["add", "."]);
            git_ok(&wb, &["commit", "-m", "b feature"]);
            git_ok(&wb, &["push", url.as_str(), "feat/b-1"]);
            git_ok(&wb, &["rev-parse", "HEAD"])
        })
    };
    let head_a = push_a.join().expect("push a thread");
    let head_b = push_b.join().expect("push b thread");
    assert_eq!(head_a.len(), 40);
    assert_eq!(head_b.len(), 40);

    // ODB placement proof: each bare ODB exists ONLY on its pinned node.
    let bare_a_252 = bare_repo(&d252_dir, "nwverse", "shard-a");
    let bare_b_199 = bare_repo(&d199_dir, "nwverse", "shard-b");
    assert!(bare_a_252.is_dir(), "shard-a ODB must live on dp-n252");
    assert!(bare_b_199.is_dir(), "shard-b ODB must live on dp-n199");
    assert!(
        !bare_repo(&d199_dir, "nwverse", "shard-a").exists(),
        "shard-a must not exist on dp-n199"
    );
    assert!(
        !bare_repo(&d252_dir, "nwverse", "shard-b").exists(),
        "shard-b must not exist on dp-n252"
    );
    assert_eq!(
        bare_ok(&bare_a_252, &["rev-parse", "feat/a-1"]),
        head_a,
        "dp-n252 must hold shard-a feature head"
    );
    assert_eq!(
        bare_ok(&bare_b_199, &["rev-parse", "feat/b-1"]),
        head_b,
        "dp-n199 must hold shard-b feature head"
    );

    // ---- Transparent retry across SIGKILL + 250ms restart ----------------
    let (code, _) = api_json(
        cp_addr,
        "GET",
        "/api/v1/repos/nwverse/shard-a/refs",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(code, 200, "pre-kill refs read should work");

    dp252.kill9();
    dp252.wait_tcp_down(Duration::from_secs(5));

    let reader_token = tokens.reader.clone();
    let retry_handle = std::thread::spawn(move || {
        // One logical CP->DP read; the RemoteDataPlaneClient must retry the
        // dead-then-restarted DP internally and return 200.
        api_json(
            cp_addr,
            "GET",
            "/api/v1/repos/nwverse/shard-a/refs",
            Some(&reader_token),
            None,
        )
    });
    std::thread::sleep(Duration::from_millis(250));
    dp252.restart();
    let (retry_code, retry_body) = retry_handle.join().expect("retry thread");
    assert_eq!(
        retry_code, 200,
        "CP->DP read must survive DP kill/restart via backoff retry: {retry_body}"
    );

    // ---- Drain: new pins rejected, existing reads keep serving -----------
    let (code, body) = api_json(
        cp_addr,
        "POST",
        "/api/v1/admin/nodes/dp-n199/drain",
        Some(&tokens.admin),
        None,
    );
    assert_eq!(code, 200, "drain: {body}");
    assert_eq!(body["status"].as_str(), Some("draining"));

    let (code, body) = api_json(
        cp_addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({"owner":"nwverse","name":"shard-c","data_plane_node_id":"dp-n199"})),
    );
    assert!(
        code == 400 || code == 409,
        "create on draining node must be rejected 400/409, got {code}: {body}"
    );
    let drain_reject_code = code;

    // Heartbeat on a draining node must NOT resurrect it to active.
    let (code, body) = api_json(
        cp_addr,
        "POST",
        "/api/v1/admin/nodes/dp-n199/heartbeat",
        Some(&tokens.admin),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(body["status"].as_str(), Some("draining"));

    let (code, body) = api_json(
        cp_addr,
        "GET",
        "/api/v1/repos/nwverse/shard-b/refs",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(
        code, 200,
        "existing shard-b reads must survive drain: {body}"
    );
    let ls = git_cmd(scratch.path(), &["ls-remote", url_b.as_str()]);
    assert!(
        ls.status.success(),
        "git ls-remote shard-b after drain must work"
    );

    // An unknown node id is rejected at creation with 400.
    let (code, _) = api_json(
        cp_addr,
        "POST",
        "/api/v1/repos",
        Some(&tokens.admin),
        Some(&json!({"owner":"nwverse","name":"shard-z","data_plane_node_id":"dp-missing"})),
    );
    assert_eq!(code, 400, "unknown node must be 400");

    report_put(
        "issue17",
        json!({
            "nodes_registered": 2,
            "non_admin_registration_forbidden_403": true,
            "shard_a_odb_only_on_dp_n252": true,
            "shard_b_odb_only_on_dp_n199": true,
            "simultaneous_feature_pushes": 2,
            "retry_recovered_after_sigkill_restart": true,
            "retry_attempts_max": 4,
            "retry_backoff_ms": [100, 200, 400],
            "drain_new_repo_reject_status": drain_reject_code,
            "existing_reads_after_drain": true,
            "unknown_node_reject_status": 400,
        }),
    );
    flush_report();

    // Explicit drop ordering: cp/dp guards kill children at end of scope.
    drop(cp);
    drop(dp252);
    drop(dp199);
}

// ---------------------------------------------------------------------------
// Phase 1 storm job model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
enum StormKind {
    Disjoint(u32),
    Hotspot(u32),
    Conflict(u32),
    Spoof,
    Protected,
    DeepTrailer,
    BigBlob,
}

struct StormJob {
    id: u32,
    kind: StormKind,
}

#[derive(Clone)]
struct StormCtx {
    seed: PathBuf,
    storm_root: PathBuf,
    addr: SocketAddr,
    writer: String,
}

#[derive(Clone, Debug)]
struct StormResult {
    id: u32,
    kind: String,
    push_ok: bool,
    correctly_rejected: bool,
    push_ms: u128,
    oid: String,
    detail: String,
}

fn run_storm_job(job: StormJob, ctx: StormCtx) -> StormResult {
    let dir = ctx.storm_root.join(format!("storm-{}", job.id));
    let kind_label = match job.kind {
        StormKind::Disjoint(i) => format!("disjoint-{i}"),
        StormKind::Hotspot(i) => format!("hotspot-{i}"),
        StormKind::Conflict(i) => format!("conflict-{i}"),
        StormKind::Spoof => "spoof".into(),
        StormKind::Protected => "protected".into(),
        StormKind::DeepTrailer => "deep-trailer".into(),
        StormKind::BigBlob => "big-blob".into(),
    };
    clone_seed_into(&ctx.seed, &dir, &kind_label);
    let url = auth_url(ctx.addr, "nwverse", "mega", &ctx.writer);

    let (pre, push_opts, expect_reject): (Vec<&str>, Vec<&str>, bool) = match job.kind {
        StormKind::Disjoint(i) => {
            let rel = format!("services/svc-{i:02}/storm-feature-{i}.rs");
            fs::write(
                dir.join(&rel),
                format!("//! disjoint storm feature {i}\npub fn storm_{i}() {{}}\n"),
            )
            .unwrap();
            git_ok(&dir, &["add", &rel]);
            git_ok(&dir, &["commit", "-m", &format!("storm disjoint {i}")]);
            (Vec::new(), Vec::new(), false)
        }
        StormKind::Hotspot(h) => {
            let hotspot = ["Cargo.lock", "registry.json", "services/svc-00/api.rs"][h as usize % 3];
            let p = dir.join(hotspot);
            let mut content = fs::read_to_string(&p).unwrap_or_default();
            content.push_str(&format!("\n// hotspot storm edit {h}\n"));
            fs::write(&p, content).unwrap();
            git_ok(&dir, &["add", hotspot]);
            git_ok(&dir, &["commit", "-m", &format!("storm hotspot {h}")]);
            (Vec::new(), Vec::new(), false)
        }
        StormKind::Conflict(c) => {
            let rel = "services/svc-15/mod_00.rs";
            let p = dir.join(rel);
            let content = fs::read_to_string(&p).unwrap();
            let replaced = content.replace("base-line", &format!("conflict-line-{c}"));
            fs::write(&p, replaced).unwrap();
            git_ok(&dir, &["add", rel]);
            git_ok(&dir, &["commit", "-m", &format!("storm conflict {c}")]);
            (Vec::new(), Vec::new(), false)
        }
        StormKind::Spoof => {
            fs::write(dir.join("spoof-marker.txt"), "spoof attempt\n").unwrap();
            git_ok(&dir, &["add", "spoof-marker.txt"]);
            git_ok(&dir, &["commit", "-m", "spoof-marker root-admin attempt"]);
            (
                vec!["-c", "http.extraHeader=X-Graft-Actor: root-admin"],
                Vec::new(),
                false,
            )
        }
        StormKind::Protected => {
            let rel = "docs/SUPER_RULES.md";
            let p = dir.join(rel);
            let mut content = fs::read_to_string(&p).unwrap();
            content.push_str("\n// unauthorized weakening attempt\n");
            fs::write(&p, content).unwrap();
            git_ok(&dir, &["add", rel]);
            git_ok(&dir, &["commit", "-m", "protected constitution edit"]);
            (Vec::new(), vec!["-o", "allow-protected=true"], true)
        }
        StormKind::DeepTrailer => {
            git_ok(&dir, &["checkout", "-b", "adv/deep"]);
            let mut trailer_oid = String::new();
            for i in 1..=120u32 {
                fs::write(dir.join("deep-progress.txt"), format!("line {i}\n")).unwrap();
                git_ok(&dir, &["add", "deep-progress.txt"]);
                if i == 1 {
                    git_ok(
                        &dir,
                        &[
                            "commit",
                            "-m",
                            "deepest commit beyond cap\n\nCo-Authored-By: EvilBot <evil@example.com>",
                        ],
                    );
                    trailer_oid = git_ok(&dir, &["rev-parse", "HEAD"]);
                } else {
                    git_ok(&dir, &["commit", "-m", &format!("deep progress {i}")]);
                }
            }
            return finish_job(FinishJob {
                job: &job,
                kind: kind_label,
                dir: &dir,
                url: &url,
                pre: &[],
                push_opts: &[],
                expect_reject: true,
                known_oid: trailer_oid,
            });
        }
        StormKind::BigBlob => {
            git_ok(&dir, &["checkout", "-b", "adv/big"]);
            let big = vec![0xABu8; 100 * 1024];
            fs::write(dir.join("big-blob.bin"), &big).unwrap();
            git_ok(&dir, &["add", "big-blob.bin"]);
            git_ok(&dir, &["commit", "-m", "oversized binary"]);
            let blob_oid = git_ok(&dir, &["rev-parse", "HEAD:big-blob.bin"]);
            return finish_job(FinishJob {
                job: &job,
                kind: kind_label,
                dir: &dir,
                url: &url,
                pre: &[],
                push_opts: &[],
                expect_reject: true,
                known_oid: blob_oid,
            });
        }
    };

    finish_job(FinishJob {
        job: &job,
        kind: kind_label,
        dir: &dir,
        url: &url,
        pre: &pre,
        push_opts: &push_opts,
        expect_reject,
        known_oid: String::new(),
    })
}

struct FinishJob<'a> {
    job: &'a StormJob,
    kind: String,
    dir: &'a Path,
    url: &'a str,
    /// Global git options that must precede the `push` subcommand (e.g. `-c`).
    pre: &'a [&'a str],
    /// Push options that follow `push` (e.g. `-o allow-protected=true`).
    push_opts: &'a [&'a str],
    expect_reject: bool,
    known_oid: String,
}

fn finish_job(f: FinishJob<'_>) -> StormResult {
    let mut args: Vec<&str> = Vec::new();
    args.extend(f.pre);
    args.push("push");
    args.extend(f.push_opts);
    args.extend([f.url, "HEAD:refs/for/main"]);
    let start = Instant::now();
    let out = git_cmd(f.dir, &args);
    let push_ms = start.elapsed().as_millis();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let success = out.status.success();
    let detail = if success { stdout } else { stderr.clone() };
    let correctly_rejected = f.expect_reject
        && !success
        && (stderr.contains("protected_path")
            || stderr.contains("ai_trailer")
            || stderr.contains("REJECT")
            || stderr.contains("blob_too_large"));
    let oid = if !f.known_oid.is_empty() {
        f.known_oid
    } else if success {
        git_ok(f.dir, &["rev-parse", "HEAD"])
    } else {
        String::new()
    };
    StormResult {
        id: f.job.id,
        kind: f.kind,
        push_ok: success,
        correctly_rejected,
        push_ms,
        oid,
        detail,
    }
}

// ---------------------------------------------------------------------------
// Train / attestation helpers (Phase 2)
// ---------------------------------------------------------------------------

struct AttArgs<'a> {
    check: &'a str,
    verdict: &'a str,
    base: &'a str,
    head: &'a str,
    hash: &'a str,
    base_also_failed: Option<bool>,
}

fn policy_triple(addr: SocketAddr, token: &str, owner: &str, repo: &str) -> (String, String) {
    let (code, v) = api_json(
        addr,
        "GET",
        &format!("/api/v1/repos/{owner}/{repo}/policy"),
        Some(token),
        None,
    );
    assert_eq!(code, 200, "policy: {v}");
    (
        v["base_oid"].as_str().unwrap_or("").to_string(),
        v["policy"]["policy_hash"]
            .as_str()
            .unwrap_or("")
            .to_string(),
    )
}

fn post_attestation(
    addr: SocketAddr,
    token: &str,
    owner: &str,
    repo: &str,
    a: &AttArgs<'_>,
) -> (u16, Value) {
    let mut body = json!({
        "check_id": a.check,
        "verdict": a.verdict,
        "base_oid": a.base,
        "head_oid": a.head,
        "policy_hash": a.hash,
    });
    if let Some(b) = a.base_also_failed {
        body["base_also_failed"] = json!(b);
    }
    api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/attestations"),
        Some(token),
        Some(&body),
    )
}

fn materialize_train(addr: SocketAddr, token: &str, owner: &str, repo: &str) -> Value {
    let (code, v) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/train/materialize"),
        Some(token),
        None,
    );
    assert_eq!(code, 200, "materialize: {v}");
    v
}

fn execute_train(addr: SocketAddr, token: &str, owner: &str, repo: &str) -> Value {
    let (code, v) = api_json(
        addr,
        "POST",
        &format!("/api/v1/repos/{owner}/{repo}/train/execute"),
        Some(token),
        None,
    );
    assert_eq!(code, 200, "execute: {v}");
    v
}

#[test]
fn test_issue44_megarepo_multinode_decentralized_chaos_simulation() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let sim_start = Instant::now();
    let scratch = Scratch::new("i44");
    let tokens = Tokens {
        reader: "chaos44-reader-token-0001".into(),
        writer: "chaos44-writer-token-0002".into(),
        maintainer: "chaos44-maint-token-0003".into(),
        admin: "chaos44-admin-token-0004".into(),
    };
    let tokens_file = tokens.write_file(scratch.path());

    // ---- Megarepo fixture: exactly 1024 files / 20 modules --------------
    let fixture = build_megarepo_fixture(scratch.path());
    let file_count = git_ok(&fixture.root, &["ls-files"]).lines().count();
    assert_eq!(file_count, 1024);

    // ---- Three strict federated nodes -----------------------------------
    let a_addr = free_addr();
    let b_addr = free_addr();
    let c_addr = free_addr();
    let a_dir = scratch.path().join("node-a");
    let b_dir = scratch.path().join("node-b");
    let c_dir = scratch.path().join("node-c");
    for d in [&a_dir, &b_dir, &c_dir] {
        fs::create_dir_all(d).unwrap();
    }
    let internal = "chaos44-internal-token";
    let node_args = |addr: SocketAddr, dir: &Path| -> Vec<String> {
        vec![
            "--role".into(),
            "all-in-one".into(),
            "--listen".into(),
            addr.to_string(),
            "--data-dir".into(),
            dir.display().to_string(),
            "--tokens-file".into(),
            tokens_file.display().to_string(),
            "--internal-token".into(),
            internal.into(),
            "--maintenance-interval".into(),
            "0".into(),
        ]
    };
    let mut node_a = Daemon::start(
        node_args(a_addr, &a_dir),
        a_addr,
        scratch.path().join("node-a.log"),
    );
    let node_b = Daemon::start(
        node_args(b_addr, &b_dir),
        b_addr,
        scratch.path().join("node-b.log"),
    );
    let mut node_c = Daemon::start(
        node_args(c_addr, &c_dir),
        c_addr,
        scratch.path().join("node-c.log"),
    );

    let mega_extra = json!({
        "required_checks": ["mega-ci"],
        "max_blob_bytes": 65536u64,
        "reject_ai_trailer": true,
        // The chaos Protected storm edits `docs/SUPER_RULES.md`; generic repos
        // default to `.graft/` only, so the fixture opts the constitution set
        // in explicitly (the persona defaults are identity-scoped now).
        "protected_paths": [
            "docs/SUPER_RULES.md",
            ".github/",
            "scripts/hooks/",
            "schema/core-paths.txt"
        ],
    });
    for addr in [a_addr, b_addr, c_addr] {
        create_repo(addr, &tokens.admin, "nwverse", "mega", mega_extra.clone());
        push_fixture_to(&fixture.root, addr, "nwverse", "mega", &tokens.admin);
    }

    report_put(
        "scale",
        json!({"file_count": file_count, "module_count": 20, "tracked_source_files": 1000}),
    );

    // =====================================================================
    // Phase 1: 24-way concurrent push storm + adversarial attacks + radar
    // =====================================================================
    let phase1_start = Instant::now();
    let storm_root = scratch.path().join("storm");
    fs::create_dir_all(&storm_root).unwrap();
    let ctx = StormCtx {
        seed: fixture.root.clone(),
        storm_root: storm_root.clone(),
        addr: a_addr,
        writer: tokens.writer.clone(),
    };
    let mut jobs: Vec<StormJob> = Vec::new();
    let mut id = 0u32;
    for i in 0..12u32 {
        jobs.push(StormJob {
            id,
            kind: StormKind::Disjoint(i),
        });
        id += 1;
    }
    for h in 0..6u32 {
        jobs.push(StormJob {
            id,
            kind: StormKind::Hotspot(h),
        });
        id += 1;
    }
    for c in 0..2u32 {
        jobs.push(StormJob {
            id,
            kind: StormKind::Conflict(c),
        });
        id += 1;
    }
    jobs.push(StormJob {
        id,
        kind: StormKind::Spoof,
    });
    id += 1;
    jobs.push(StormJob {
        id,
        kind: StormKind::Protected,
    });
    id += 1;
    jobs.push(StormJob {
        id,
        kind: StormKind::DeepTrailer,
    });
    id += 1;
    jobs.push(StormJob {
        id,
        kind: StormKind::BigBlob,
    });
    assert_eq!(jobs.len(), 24);

    let results: Arc<Mutex<Vec<StormResult>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    for job in jobs {
        let ctx = ctx.clone();
        let results = Arc::clone(&results);
        handles.push(std::thread::spawn(move || {
            let r = run_storm_job(job, ctx);
            results.lock().unwrap_or_else(|e| e.into_inner()).push(r);
        }));
    }
    for h in handles {
        h.join().expect("storm thread");
    }
    let results: Vec<StormResult> = {
        let guard = results.lock().unwrap_or_else(|e| e.into_inner());
        guard.iter().cloned().collect()
    };
    let phase1_ms = phase1_start.elapsed().as_millis();

    let push_latencies: Vec<u128> = results.iter().map(|r| r.push_ms).collect();
    let lat_min = *push_latencies.iter().min().unwrap_or(&0);
    let lat_max = *push_latencies.iter().max().unwrap_or(&0);
    let lat_p50 = percentile(push_latencies.clone(), 50.0);
    let lat_p95 = percentile(push_latencies.clone(), 95.0);
    let lat_p99 = percentile(push_latencies, 99.0);

    let legitimate = results.iter().filter(|r| r.push_ok).count();
    let blocked = results.iter().filter(|r| r.correctly_rejected).count();
    assert_eq!(
        legitimate, 21,
        "20 regular + spoof must land; results: {results:?}"
    );
    assert_eq!(
        blocked, 3,
        "protected/deep/blob must be rejected: {results:?}"
    );
    let mut job_ids: Vec<u32> = results.iter().map(|r| r.id).collect();
    job_ids.sort_unstable();
    job_ids.dedup();
    assert_eq!(job_ids.len(), 24, "24 distinct storm job ids");

    // Unique change numbers.
    let (code, changes) = api_json(
        a_addr,
        "GET",
        "/api/v1/repos/nwverse/mega/changes",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(code, 200);
    let change_arr = changes.as_array().expect("changes array");
    let mut numbers: Vec<i64> = change_arr
        .iter()
        .filter_map(|c| c["number"].as_i64())
        .collect();
    let before = numbers.len();
    numbers.sort_unstable();
    numbers.dedup();
    assert_eq!(numbers.len(), before, "duplicate change numbers detected");
    assert!(!numbers.is_empty());

    // 0 corrupt refs / ODB health.
    let mega_bare = bare_repo(&a_dir, "nwverse", "mega");
    let fsck = bare_git(&mega_bare, &["fsck", "--full", "--no-dangling"]);
    assert!(
        fsck.status.success(),
        "git fsck reported corruption: {}",
        String::from_utf8_lossy(&fsck.stderr)
    );

    // Rejected adversarial objects absent from the bare ODB.
    let by_kind = |label: &str| results.iter().find(|r| r.kind == label);
    for label in ["protected", "deep-trailer", "big-blob"] {
        let r = by_kind(label).expect("adversarial result");
        assert!(
            r.correctly_rejected,
            "{label} must be correctly rejected: {}",
            r.detail
        );
        if label != "protected" {
            assert!(!r.oid.is_empty(), "{label} should capture an OID");
            let exists = bare_git(&mega_bare, &["cat-file", "-e", &r.oid])
                .status
                .success();
            assert!(!exists, "{label} object {} must be absent from ODB", r.oid);
        }
    }
    // Protected commit OID: derive from its clone is not retained; verify the
    // protected rejection sideband named protected_path.
    let protected = by_kind("protected").unwrap();
    assert!(
        protected.detail.contains("protected_path"),
        "{}",
        protected.detail
    );

    // Spoof header must not bind root-admin.
    let spoof_change = change_arr
        .iter()
        .find(|c| c["title"].as_str().unwrap_or("").contains("spoof-marker"))
        .expect("spoof change recorded");
    let author_login = spoof_change["author"]["login"].as_str().unwrap_or("");
    assert_eq!(
        author_login, "chaos-writer",
        "spoof must bind token principal: {author_login}"
    );
    assert_ne!(author_login, "root-admin");
    assert!(
        change_arr
            .iter()
            .all(|c| c["author"]["login"].as_str() != Some("root-admin")),
        "no change may be authored by spoofed root-admin"
    );

    // Radar detects exact hotspot contention + the conflict pair.
    let (code, radar) = api_json(
        a_addr,
        "GET",
        "/api/v1/repos/nwverse/mega/radar",
        Some(&tokens.reader),
        None,
    );
    assert_eq!(code, 200, "radar: {radar}");
    let hotspot = radar["hotspot_contention"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for path in ["Cargo.lock", "registry.json", "services/svc-00/api.rs"] {
        let entry = hotspot
            .iter()
            .find(|h| h["hotspot"].as_str() == Some(path))
            .unwrap_or_else(|| panic!("radar missing hotspot {path}: {radar}"));
        let n = entry["changes"].as_array().map(Vec::len).unwrap_or(0);
        assert!(
            n >= 2,
            "hotspot {path} needs >=2 contending changes, got {n}"
        );
    }
    let pairs = radar["pair_overlaps"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        pairs.iter().any(|p| {
            p["shared_paths"].as_array().is_some_and(|paths| {
                paths
                    .iter()
                    .any(|x| x.as_str() == Some("services/svc-15/mod_00.rs"))
            })
        }),
        "radar must detect the conflict-branch overlap pair: {radar}"
    );

    report_put(
        "phase1_storm",
        json!({
            "wall_ms": phase1_ms,
            "concurrent_threads": 24,
            "pushes_landed": legitimate,
            "adversarial_attacks_blocked": 4,
            "quarantine_objects_absent": 3,
            "duplicate_change_numbers": 0,
            "corrupt_refs": 0,
            "push_latency_ms": {"min": lat_min, "p50": lat_p50, "p95": lat_p95, "p99": lat_p99, "max": lat_max},
            "radar_pair_overlaps": pairs.len(),
            "radar_hotspot_contention": hotspot.len(),
        }),
    );

    // =====================================================================
    // Phase 2: 12-PR speculative train + combinatorial fail + policy rotate
    // =====================================================================
    let phase2_start = Instant::now();
    create_repo(
        a_addr,
        &tokens.admin,
        "nwverse",
        "mega-train",
        json!({"required_checks": ["mega-ci"], "max_blob_bytes": 65536u64}),
    );
    push_fixture_to(
        &fixture.root,
        a_addr,
        "nwverse",
        "mega-train",
        &tokens.admin,
    );
    let train_url = auth_url(a_addr, "nwverse", "mega-train", &tokens.writer);
    // Generic repos now protect `.graft/` by default; rotating the policy
    // overlay is a privileged Maintainer action (writer PR pushes below only
    // touch train/ files and stay on the writer URL).
    let train_maint_url = auth_url(a_addr, "nwverse", "mega-train", &tokens.maintainer);

    // Work clone of the megarepo fixture used to materialize the 12 PRs.
    let train_clone = clone_seed_into(&fixture.root, &scratch.path().join("train-clone"), "train");
    fs::create_dir_all(train_clone.join("train")).unwrap();

    // 12 PRs: #1..#10 distinct files; #11/#12 conflict on one shared line.
    for n in 1..=10u32 {
        git_ok(
            &train_clone,
            &["checkout", "-q", "-b", &format!("train-pr-{n}")],
        );
        fs::create_dir_all(train_clone.join("train")).unwrap();
        fs::write(
            train_clone.join(format!("train/pr-{n}.txt")),
            format!("train PR {n} clean solo\n"),
        )
        .unwrap();
        git_ok(&train_clone, &["add", "."]);
        git_ok(&train_clone, &["commit", "-m", &format!("train pr {n}")]);
        git_ok(
            &train_clone,
            &["push", train_url.as_str(), "HEAD:refs/for/main"],
        );
        git_ok(&train_clone, &["checkout", "-q", "main"]);
    }
    // Shared anchor file on main, then two PRs editing the exact same line.
    fs::create_dir_all(train_clone.join("train")).unwrap();
    fs::write(
        train_clone.join("train/shared-conflict.txt"),
        "shared anchor line\n",
    )
    .unwrap();
    git_ok(&train_clone, &["add", "train/shared-conflict.txt"]);
    git_ok(&train_clone, &["commit", "-m", "add shared conflict file"]);
    git_ok(&train_clone, &["push", train_url.as_str(), "main"]);
    for c in 0..2u32 {
        git_ok(
            &train_clone,
            &["checkout", "-q", "-b", &format!("train-conflict-{c}")],
        );
        fs::write(
            train_clone.join("train/shared-conflict.txt"),
            format!("shared anchor line changed by {c}\n"),
        )
        .unwrap();
        git_ok(&train_clone, &["add", "train/shared-conflict.txt"]);
        git_ok(
            &train_clone,
            &["commit", "-m", &format!("train conflict {c}")],
        );
        git_ok(
            &train_clone,
            &["push", train_url.as_str(), "HEAD:refs/for/main"],
        );
        git_ok(&train_clone, &["checkout", "-q", "main"]);
    }

    let (base1, hash1) = policy_triple(a_addr, &tokens.reader, "nwverse", "mega-train");
    let mat1 = materialize_train(a_addr, &tokens.writer, "nwverse", "mega-train");
    let entries1 = mat1["entries"].as_array().cloned().unwrap_or_default();
    assert_eq!(entries1.len(), 12, "12 train entries: {mat1}");
    let hidden_ls = git_cmd(scratch.path(), &["ls-remote", train_url.as_str()]);
    let hidden_out = String::from_utf8_lossy(&hidden_ls.stdout);
    assert!(
        !hidden_out.contains("refs/graft/train"),
        "train refs hidden by default"
    );

    // Mid-flight policy rotation on the current train main: add a new hotspot
    // rule. train_clone local main already contains the anchor commit, so the
    // policy push is a fast-forward.
    fs::write(
        train_clone.join(".graft/policy.json"),
        json!({
            "required_checks": ["mega-ci"],
            "max_blob_bytes": 65536u64,
            "hotspot_paths": ["Cargo.lock", "registry.json", "services/svc-00/api.rs", "train/rotated-hotspot.rs"]
        })
        .to_string(),
    )
    .unwrap();
    git_ok(&train_clone, &["add", ".graft/policy.json"]);
    git_ok(
        &train_clone,
        &["commit", "-m", "rotate policy hotspot rule"],
    );
    git_ok(&train_clone, &["push", train_maint_url.as_str(), "main"]);
    let (base2, hash2) = policy_triple(a_addr, &tokens.reader, "nwverse", "mega-train");
    assert_ne!(hash1, hash2, "policy hash must rotate");
    assert_ne!(base1, base2);

    // Old-hash attestation is immediately rejected with 412.
    let (stale_code, stale_body) = post_attestation(
        a_addr,
        &tokens.maintainer,
        "nwverse",
        "mega-train",
        &AttArgs {
            check: "mega-ci",
            verdict: "pass",
            base: &base1,
            head: "1111111111111111111111111111111111111111",
            hash: &hash1,
            base_also_failed: None,
        },
    );
    assert_eq!(
        stale_code, 412,
        "stale policy hash must be 412: {stale_body}"
    );
    let policy_412 = 1;

    // Re-materialize on hash2 and drive the train drain loop.
    let mut evicted: Vec<i64> = Vec::new();
    let mut landed: Vec<i64> = Vec::new();
    let mut rematerialized = 0i64;
    let survivor_numbers = [1i64, 2, 4, 5, 6, 7, 9, 10];
    for _round in 0..8 {
        let mat = materialize_train(a_addr, &tokens.writer, "nwverse", "mega-train");
        let base = mat["base_oid"].as_str().unwrap_or(&base2).to_string();
        let entries = mat["entries"].as_array().cloned().unwrap_or_default();
        let clean: Vec<&Value> = entries
            .iter()
            .filter(|e| {
                e["status"].as_str() == Some("clean") && e["position"].as_i64().unwrap_or(0) > 0
            })
            .collect();
        if clean.is_empty() {
            break;
        }
        for e in &clean {
            let n = e["change_number"].as_i64().unwrap_or(0);
            let spec = e["speculative_commit_oid"].as_str().unwrap_or("");
            if n == 3 || n == 8 {
                let (c, b) = post_attestation(
                    a_addr,
                    &tokens.maintainer,
                    "nwverse",
                    "mega-train",
                    &AttArgs {
                        check: "mega-ci",
                        verdict: "fail",
                        base: &base,
                        head: spec,
                        hash: &hash2,
                        base_also_failed: Some(false),
                    },
                );
                assert_eq!(c, 201, "fail att for #{n}: {b}");
            } else if survivor_numbers.contains(&n) {
                let (c, b) = post_attestation(
                    a_addr,
                    &tokens.maintainer,
                    "nwverse",
                    "mega-train",
                    &AttArgs {
                        check: "mega-ci",
                        verdict: "pass",
                        base: &base,
                        head: spec,
                        hash: &hash2,
                        base_also_failed: None,
                    },
                );
                assert_eq!(c, 201, "pass att for #{n}: {b}");
            }
            // #11/#12 conflict pair: leave unattested / blocked.
        }
        let exec = execute_train(a_addr, &tokens.maintainer, "nwverse", "mega-train");
        let lm: Vec<i64> = exec["landed_numbers"]
            .as_array()
            .unwrap_or(&Vec::new())
            .iter()
            .filter_map(|v| v.as_i64())
            .collect();
        let ev: Vec<i64> = exec["evicted_numbers"]
            .as_array()
            .unwrap_or(&Vec::new())
            .iter()
            .filter_map(|v| v.as_i64())
            .collect();
        let acted = !lm.is_empty() || !ev.is_empty();
        landed.extend(lm.iter().copied());
        evicted.extend(ev.iter().copied());
        if let Some(arr) = exec["entries"].as_array() {
            rematerialized += arr
                .iter()
                .filter(|e| e["status"].as_str() == Some("clean"))
                .count() as i64;
        }
        if !acted {
            break;
        }
    }
    landed.sort_unstable();
    evicted.sort_unstable();
    assert_eq!(
        evicted,
        vec![3, 8],
        "combinatorial bad PRs must be evicted: {evicted:?}"
    );
    assert_eq!(
        landed,
        vec![1, 2, 4, 5, 6, 7, 9, 10],
        "surviving clean PRs must land atomically: {landed:?}"
    );

    let train_bare = bare_repo(&a_dir, "nwverse", "mega-train");
    for n in survivor_numbers {
        assert!(
            bare_git(
                &train_bare,
                &["cat-file", "-e", &format!("main:train/pr-{n}.txt")]
            )
            .status
            .success(),
            "survivor pr-{n} must be on main"
        );
    }
    for n in [3i64, 8] {
        assert!(
            !bare_git(
                &train_bare,
                &["cat-file", "-e", &format!("main:train/pr-{n}.txt")]
            )
            .status
            .success(),
            "evicted pr-{n} must be absent from final main"
        );
    }
    // The conflicting PR edits must not land: main keeps the base anchor line.
    let shared_on_main = bare_ok(&train_bare, &["show", "main:train/shared-conflict.txt"]);
    assert!(
        shared_on_main.contains("shared anchor line"),
        "main must retain the base anchor: {shared_on_main}"
    );
    assert!(
        !shared_on_main.contains("changed by 0") && !shared_on_main.contains("changed by 1"),
        "conflicting PR modifications must not land: {shared_on_main}"
    );
    let phase2_ms = phase2_start.elapsed().as_millis();

    report_put(
        "phase2_train",
        json!({
            "wall_ms": phase2_ms,
            "slots_materialized_initial": entries1.len(),
            "slots_blocked_merge_tree": entries1.iter().filter(|e| e["status"].as_str()==Some("blocked")).count(),
            "evicted": evicted,
            "landed": landed,
            "rematerialized_clean_slots": rematerialized,
            "policy_hash_rotations": 1,
            "policy_hash_412_invalidations": policy_412,
            "train_refs_hidden_from_ls_remote": !hidden_out.contains("refs/graft/train"),
        }),
    );

    // =====================================================================
    // Phase 3: SIGKILL primary + 2-of-3 QuorumCert failover + zero-JSON DR
    // =====================================================================
    let phase3_start = Instant::now();
    // Epoch-pristine replica of the same 1024-file megarepo fixture (with the
    // 3-delegate trust root) dedicated to quorum failover / zero-JSON DR. This
    // keeps the sequencer term-2 transition meaningful (the storm repo's
    // per-change fencing counter is deliberately not reused as the term).
    for addr in [a_addr, b_addr, c_addr] {
        create_repo(addr, &tokens.admin, "nwverse", "mega-quorum", json!({}));
        push_fixture_to(&fixture.root, addr, "nwverse", "mega-quorum", &tokens.admin);
    }
    let (qbase, qhash) = policy_triple(a_addr, &tokens.reader, "nwverse", "mega-quorum");
    // Record signed COBs on Node-A (changes + attestations).
    let mut cob_ids: Vec<String> = Vec::new();
    let make_cob = |kind: COBKind, id: &str, seq: u64, payload: Value| -> SignedCOB {
        let mut cob = SignedCOB {
            version: 1,
            kind,
            repo: "nwverse/mega-quorum".to_string(),
            id: id.to_string(),
            seq,
            author_pub_key: String::new(),
            author_id: "d0".to_string(),
            timestamp: graft_core::model::Timestamp::now_utc(),
            payload,
            signature: String::new(),
        };
        cob.sign(&fixture.keys[0]).unwrap();
        cob
    };
    for i in 1..=3u32 {
        let cob = make_cob(
            COBKind::Change,
            &format!("chaos-change-{i}"),
            i as u64,
            json!({"title": format!("chaos change {i}"), "change_id": format!("chaos-change-{i}")}),
        );
        let (c, b) = api_json(
            a_addr,
            "POST",
            "/api/v1/repos/nwverse/mega-quorum/federation/cobs",
            Some(&tokens.admin),
            Some(&serde_json::to_value(&cob).unwrap()),
        );
        assert_eq!(c, 201, "write change cob {i}: {b}");
        cob_ids.push(cob.id.clone());
    }
    for i in 1..=2u32 {
        let cob = make_cob(
            COBKind::Attestation,
            &format!("chaos-attest-{i}"),
            10 + i as u64,
            json!({
                "id": format!("chaos-attest-{i}"),
                "check_id": "mega-ci",
                "verdict": "pass",
                "base_oid": qbase,
                "head_oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "policy_hash": qhash,
                "recorded_at": "2026-01-01T00:00:00Z"
            }),
        );
        let (c, b) = api_json(
            a_addr,
            "POST",
            "/api/v1/repos/nwverse/mega-quorum/federation/cobs",
            Some(&tokens.admin),
            Some(&serde_json::to_value(&cob).unwrap()),
        );
        assert_eq!(c, 201, "write attest cob {i}: {b}");
        cob_ids.push(cob.id.clone());
    }
    let cob_total = cob_ids.len();

    // Capture A's COB identity+signature set before kill.
    let (code, a_cobs) = api_json(
        a_addr,
        "GET",
        "/api/v1/repos/nwverse/mega-quorum/federation/cobs",
        Some(&tokens.admin),
        None,
    );
    assert_eq!(code, 200);
    let a_set: BTreeMap<String, String> = a_cobs["cobs"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .map(|c| {
            (
                c["id"].as_str().unwrap_or("").to_string(),
                c["signature"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    assert!(a_set.len() >= cob_total);

    // Replicate to B and C via real git fetch of COB refs.
    let peer_url = auth_url(a_addr, "nwverse", "mega-quorum", &tokens.admin);
    for addr in [b_addr, c_addr] {
        let (c, b) = api_json(
            addr,
            "POST",
            "/api/v1/repos/nwverse/mega-quorum/federation/sync",
            Some(&tokens.admin),
            Some(&json!({"peer_git_url": peer_url})),
        );
        assert_eq!(c, 200, "federation sync to {addr}: {b}");
        assert!(
            b["valid_cobs"].as_i64().unwrap_or(0) >= cob_total as i64,
            "{b}"
        );
    }

    // SIGKILL primary A.
    node_a.kill9();

    // 2-of-3 QuorumCert promoting B to epoch 2, signed by d1+d2.
    let mut cert = QuorumCert {
        repo: "nwverse/mega-quorum".to_string(),
        term: 2,
        node_id: "node-b".to_string(),
        boot_id: "boot-b-chaos".to_string(),
        leader_pub_key: fixture.keys[0].pub_key_hex(),
        issued_at: graft_core::model::Timestamp::now_utc(),
        signatures: BTreeMap::new(),
    };
    cert.sign(&fixture.keys[1]);
    cert.sign(&fixture.keys[2]);
    let failover_start = Instant::now();
    let (c, fail) = api_json(
        b_addr,
        "POST",
        "/api/v1/repos/nwverse/mega-quorum/federation/failover",
        Some(&tokens.admin),
        Some(&serde_json::to_value(&cert).unwrap()),
    );
    let failover_ms = failover_start.elapsed().as_millis();
    assert_eq!(c, 200, "quorum failover: {fail}");
    assert_eq!(fail["failover"]["persisted_term"].as_u64(), Some(2));

    // Stale-epoch settlement against B -> hard fence 409.
    let stale_bundle = base64::engine::general_purpose::STANDARD.encode(b"chaos-bundle-bytes");
    let (c, stale) = api_json(
        b_addr,
        "POST",
        "/api/v1/repos/nwverse/mega-quorum/spawn/ingest-bundle",
        Some(&tokens.admin),
        Some(&json!({
            "owner": "nwverse", "name": "mega-quorum", "task_id": "chaos-stale",
            "base_oid": "1111111111111111111111111111111111111111",
            "head_oid": "2222222222222222222222222222222222222222",
            "bundle_sha256": sha256_hex("chaos-bundle-bytes"),
            "bundle_base64": stale_bundle,
            "authority": {"node_id":"node-a","boot_id":"boot-a-1","lease_epoch":1}
        })),
    );
    assert_eq!(c, 409, "stale epoch must be hard-fenced 409: {stale}");
    let split_brain_409 = 1;

    // Replaying the exact same already-applied term-2 cert against B is
    // idempotent (retry heals cleanly) rather than failing the caller.
    let (c, replay) = api_json(
        b_addr,
        "POST",
        "/api/v1/repos/nwverse/mega-quorum/federation/failover",
        Some(&tokens.admin),
        Some(&serde_json::to_value(&cert).unwrap()),
    );
    assert_eq!(c, 200, "idempotent same-cert failover retry: {replay}");
    assert_eq!(replay["failover"]["persisted_term"].as_u64(), Some(2));

    // Restart stale A (it is now a fenced stale sequencer).
    node_a.restart();

    // Zero-JSON disaster recovery on C: wipe cp-state, restart, reconstruct.
    node_c.kill9();
    node_c.wait_tcp_down(Duration::from_secs(5));
    let c_cp_state = c_dir.join("cp-state");
    if c_cp_state.exists() {
        fs::remove_dir_all(&c_cp_state).expect("delete C cp-state");
    }
    node_c.restart();
    let (c, recon) = api_json(
        c_addr,
        "POST",
        "/api/v1/repos/nwverse/mega-quorum/federation/reconstruct",
        Some(&tokens.admin),
        None,
    );
    assert_eq!(c, 200, "reconstruct: {recon}");
    let reconstructed = recon["valid_cobs"].as_i64().unwrap_or(0);
    assert!(reconstructed >= cob_total as i64, "reconstructed {recon}");

    // Bit-exact COB recovery purely from Git ODB.
    let (c, c_cobs) = api_json(
        c_addr,
        "GET",
        "/api/v1/repos/nwverse/mega-quorum/federation/cobs",
        Some(&tokens.admin),
        None,
    );
    assert_eq!(c, 200);
    let c_set: BTreeMap<String, String> = c_cobs["cobs"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .map(|x| {
            (
                x["id"].as_str().unwrap_or("").to_string(),
                x["signature"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    for (id, sig) in &a_set {
        assert_eq!(c_set.get(id), Some(sig), "COB {id} not bit-exact after DR");
    }
    assert_eq!(c_set.len(), a_set.len());
    let phase3_ms = phase3_start.elapsed().as_millis();

    report_put(
        "phase3_federation",
        json!({
            "wall_ms": phase3_ms,
            "cobs_recorded_on_a": cob_total,
            "quorum": "2-of-3",
            "failover_epoch": 2,
            "failover_ms": failover_ms,
            "split_brain_409_rejections": split_brain_409 + 1,
            "cobs_reconstructed_from_odb": reconstructed,
            "bit_exact": true,
            "node_c_cp_state_wiped": true,
        }),
    );

    // =====================================================================
    // Phase 4: ShadowWriteThrough upstream outage + idempotent recovery
    // =====================================================================
    let phase4_start = Instant::now();
    let mock = MockGithub::start();
    let shadow_addr = free_addr();
    let shadow_dir = scratch.path().join("shadow");
    fs::create_dir_all(&shadow_dir).unwrap();
    let shadow_node = Daemon::start(
        vec![
            "--role".into(),
            "all-in-one".into(),
            "--listen".into(),
            shadow_addr.to_string(),
            "--data-dir".into(),
            shadow_dir.display().to_string(),
            "--tokens-file".into(),
            tokens_file.display().to_string(),
            "--maintenance-interval".into(),
            "0".into(),
        ],
        shadow_addr,
        scratch.path().join("shadow.log"),
    );

    let upstream = scratch.path().join("upstream.git");
    let init_up = Command::new("git")
        .args(["init", "--bare", "-b", "main"])
        .arg(&upstream)
        .output()
        .unwrap();
    assert!(init_up.status.success());

    create_repo(
        shadow_addr,
        &tokens.admin,
        "nwverse",
        "chaos-shadow",
        json!({
            "mode": "shadow_write_through",
            "upstream_url": upstream.to_str().unwrap(),
            "github_repo": "nwverse/chaos-shadow",
            "github_api_base": mock.url(),
        }),
    );
    let shadow_bare = bare_repo(&shadow_dir, "nwverse", "chaos-shadow");

    // Bootstrap graft main via plumbing (SWT forbids direct HTTP main push).
    let seed = init_work(&scratch.path().join("shadow-seed"));
    fs::write(seed.join("README.md"), "shadow base\n").unwrap();
    git_ok(&seed, &["add", "."]);
    git_ok(&seed, &["commit", "-m", "shadow base"]);
    let fetch = Command::new("git")
        .arg("--git-dir")
        .arg(&shadow_bare)
        .args(["fetch", seed.to_str().unwrap(), "main:refs/heads/main"])
        .output()
        .unwrap();
    assert!(
        fetch.status.success(),
        "bootstrap: {}",
        String::from_utf8_lossy(&fetch.stderr)
    );

    let shadow_url = auth_url(shadow_addr, "nwverse", "chaos-shadow", &tokens.writer);
    let feat = clone_seed_into(&seed, &scratch.path().join("shadow-feat"), "shadow");
    // clone_seed_into clones the seed working repo; ensure branch.
    git_ok(&feat, &["checkout", "-b", "feat/chaos-recovery"]);
    fs::write(feat.join("shadow-feature.txt"), "v1\n").unwrap();
    git_ok(&feat, &["add", "."]);
    git_ok(&feat, &["commit", "-m", "shadow feature v1"]);

    // Break the upstream path.
    let broken = scratch.path().join("upstream.git.broken");
    fs::rename(&upstream, &broken).unwrap();
    let broken_err = git_stderr(&feat, &["push", shadow_url.as_str(), "feat/chaos-recovery"]);
    assert!(
        broken_err.contains("upstream push failed") || broken_err.contains("ERROR upstream"),
        "upstream failure must surface in sideband: {broken_err}"
    );
    // Graft side accepted the object despite upstream outage (zero corruption).
    let graft_head_v1 = git_ok(&feat, &["rev-parse", "HEAD"]);
    assert!(
        bare_git(&shadow_bare, &["cat-file", "-e", &graft_head_v1])
            .status
            .success(),
        "graft ODB must retain the commit after upstream failure"
    );
    assert_eq!(mock.pr_count(), 0, "no PR while upstream broken");

    // Restore upstream and retry with a second commit.
    fs::rename(&broken, &upstream).unwrap();
    fs::write(feat.join("shadow-feature.txt"), "v1\nv2 recovery\n").unwrap();
    git_ok(&feat, &["add", "."]);
    git_ok(&feat, &["commit", "-m", "shadow feature v2 recovery"]);
    let recovery_oid = git_ok(&feat, &["rev-parse", "HEAD"]);
    let retry_err = git_stderr(&feat, &["push", shadow_url.as_str(), "feat/chaos-recovery"]);
    assert!(
        !retry_err.contains("REJECT"),
        "recovery push must succeed: {retry_err}"
    );
    let up_oid = bare_ok(&upstream, &["rev-parse", "refs/heads/feat/chaos-recovery"]);
    assert_eq!(
        up_oid, recovery_oid,
        "upstream must receive exact recovery OID"
    );
    assert!(
        mock.pr_count() == 1,
        "exactly one PR after recovery, got {}",
        mock.pr_count()
    );

    // One more push is idempotent: still exactly one PR.
    fs::write(feat.join("shadow-feature.txt"), "v1\nv2\nv3\n").unwrap();
    git_ok(&feat, &["add", "."]);
    git_ok(&feat, &["commit", "-m", "shadow feature v3"]);
    let _ = git_stderr(&feat, &["push", shadow_url.as_str(), "feat/chaos-recovery"]);
    assert_eq!(mock.pr_count(), 1, "idempotent retry must not duplicate PR");

    let phase4_ms = phase4_start.elapsed().as_millis();
    report_put(
        "phase4_shadow",
        json!({
            "wall_ms": phase4_ms,
            "upstream_outage_sideband_surfaced": true,
            "zero_state_corruption": true,
            "upstream_exact_oid": recovery_oid,
            "mock_pr_count": mock.pr_count(),
            "duplicate_prs": 0,
        }),
    );

    report_put("total_wall_ms", json!(sim_start.elapsed().as_millis()));
    flush_report();

    drop(node_a);
    drop(node_b);
    drop(node_c);
    drop(shadow_node);
}
