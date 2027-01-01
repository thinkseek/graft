//! Real-binary 48-way mixed-concurrency fleet stress & verification harness.
//!
//! Exercises 48 concurrent threads (modeling 48 workers + 16 gates) hitting a
//! real `graftd --role all-in-one` daemon across Smart HTTP (`git ls-remote`,
//! `git fetch`), CP/DP reads (`/changes`, `/radar`, `/train`, `/scan`,
//! `/metrics`), and concurrent CP WAL mutations (lease acquire/release,
//! attestation writes).

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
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
            "graftd-fleet-{prefix}-{}-{}",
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
            "id": "tok-fleet-admin",
            "token_sha256": sha256_hex(raw_token),
            "principal": {"kind": "human", "login": "fleet-admin", "role": "admin"},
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
    fn spawn(addr: SocketAddr, data: &Path, tokens: &Path, log_path: &Path) -> Self {
        let log_file = fs::File::create(log_path).expect("create log");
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
        cmd.stdout(Stdio::from(log_file.try_clone().unwrap()))
            .stderr(Stdio::from(log_file));
        let mut child = cmd.spawn().expect("spawn graftd");
        let deadline = Instant::now() + Duration::from_secs(15);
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
            std::thread::sleep(Duration::from_millis(25));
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
) -> Result<(u16, String), String> {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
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
    s.write_all(req.as_bytes())
        .map_err(|e| format!("write head: {e}"))?;
    if !payload.is_empty() {
        s.write_all(&payload)
            .map_err(|e| format!("write body: {e}"))?;
    }
    let mut raw = String::new();
    s.read_to_string(&mut raw)
        .map_err(|e| format!("read resp: {e}"))?;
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
    Ok((status, body_str))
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
        .env("GIT_AUTHOR_NAME", "Fleet")
        .env("GIT_AUTHOR_EMAIL", "fleet@local")
        .env("GIT_COMMITTER_NAME", "Fleet")
        .env("GIT_COMMITTER_EMAIL", "fleet@local");
    cmd.output().expect("run git")
}

fn seed_fleet_repo(scratch: &Path, addr: SocketAddr, token: &str) -> (String, String, Vec<String>) {
    let (st, body) = http_json(
        addr,
        token,
        "POST",
        "/api/v1/repos",
        Some(&json!({"owner": "fleet", "name": "monorepo", "default_branch": "main"})),
    )
    .expect("create repo");
    assert!(st == 200 || st == 201, "create repo status={st}: {body}");

    let seed = scratch.join("seed-repo");
    fs::create_dir_all(&seed).unwrap();
    assert!(git_cmd(&seed, &["init", "-b", "main"]).status.success());
    for idx in 0..40 {
        let dir = seed.join(format!("pkg-{:02}", idx % 8));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(format!("mod_{idx:02}.rs")),
            format!("pub fn f_{idx}() -> u64 {{ {idx} }}\n"),
        )
        .unwrap();
    }
    assert!(git_cmd(&seed, &["add", "."]).status.success());
    assert!(
        git_cmd(&seed, &["commit", "-m", "initial monorepo"])
            .status
            .success()
    );
    let main_oid = String::from_utf8_lossy(&git_cmd(&seed, &["rev-parse", "HEAD"]).stdout)
        .trim()
        .to_string();

    let remote = format!("http://admin:{token}@{addr}/fleet/monorepo.git");
    let push_main = git_cmd(&seed, &["push", &remote, "main:main"]);
    assert!(
        push_main.status.success(),
        "push main failed: {}",
        String::from_utf8_lossy(&push_main.stderr)
    );

    let mut change_heads = Vec::new();
    for i in 0..4 {
        let branch = format!("feat-{i}");
        assert!(
            git_cmd(&seed, &["checkout", "-B", &branch, "main"])
                .status
                .success()
        );
        fs::write(
            seed.join(format!("pkg-0{i}/feat_{i}.rs")),
            format!("pub fn feat_{i}() -> u64 {{ {} }}\n", i + 100),
        )
        .unwrap();
        assert!(git_cmd(&seed, &["add", "."]).status.success());
        assert!(
            git_cmd(&seed, &["commit", "-m", &format!("feature {i}")])
                .status
                .success()
        );
        let head_oid = String::from_utf8_lossy(&git_cmd(&seed, &["rev-parse", "HEAD"]).stdout)
            .trim()
            .to_string();
        let push_ch = git_cmd(&seed, &["push", &remote, "HEAD:refs/for/main"]);
        assert!(
            push_ch.status.success(),
            "push change {i} failed: {}",
            String::from_utf8_lossy(&push_ch.stderr)
        );
        change_heads.push(head_oid);
    }

    (remote, main_oid, change_heads)
}

fn percentile_ms(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = (((sorted_us.len() - 1) as f64) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0
}

struct WorkerCtx<'a> {
    tid: usize,
    addr: SocketAddr,
    token: &'a str,
    remote: &'a str,
    clone_dir: &'a Path,
    main_oid: &'a str,
    head_oid: &'a str,
}

fn run_worker_op(ctx: &WorkerCtx<'_>, iter: usize) -> Result<usize, String> {
    let tid = ctx.tid;
    let addr = ctx.addr;
    let token = ctx.token;
    let remote = ctx.remote;
    let clone_dir = ctx.clone_dir;
    let main_oid = ctx.main_oid;
    let head_oid = ctx.head_oid;
    let kind = (tid + iter) % 8;
    match kind {
        0 => {
            let ls = git_cmd(clone_dir, &["ls-remote", remote, "refs/heads/main"]);
            if !ls.status.success() {
                return Err(format!(
                    "git ls-remote failed: {}",
                    String::from_utf8_lossy(&ls.stderr)
                ));
            }
            if iter.is_multiple_of(2) {
                let fetch = git_cmd(clone_dir, &["fetch", remote, "refs/heads/main"]);
                if !fetch.status.success() {
                    return Err(format!(
                        "git fetch failed: {}",
                        String::from_utf8_lossy(&fetch.stderr)
                    ));
                }
                return Ok(2);
            }
            Ok(1)
        }
        1 => {
            let (st, body) = http_json(
                addr,
                token,
                "GET",
                "/api/v1/repos/fleet/monorepo/changes",
                None,
            )?;
            if st != 200 {
                return Err(format!("GET /changes status={st} body={body}"));
            }
            Ok(1)
        }
        2 => {
            let (st, body) = http_json(
                addr,
                token,
                "GET",
                "/api/v1/repos/fleet/monorepo/radar",
                None,
            )?;
            if st != 200 {
                return Err(format!("GET /radar status={st} body={body}"));
            }
            Ok(1)
        }
        3 => {
            let (st, body) = http_json(
                addr,
                token,
                "GET",
                "/api/v1/repos/fleet/monorepo/train",
                None,
            )?;
            if st != 200 {
                return Err(format!("GET /train status={st} body={body}"));
            }
            Ok(1)
        }
        4 => {
            let payload = json!({
                "scope": {"kind": "full_tree", "rev": "main"},
                "binary_mode": {"kind": "skip_binary"},
            });
            let (st, body) = http_json(
                addr,
                token,
                "POST",
                "/api/v1/repos/fleet/monorepo/scan",
                Some(&payload),
            )?;
            if st != 200 {
                return Err(format!("POST /scan status={st} body={body}"));
            }
            Ok(1)
        }
        5 => {
            let lease_req = json!({
                "scope_kind": "path_prefix",
                "scope_value": format!("pkg-fleet/worker-{tid}-{iter}/"),
                "ttl_seconds": 60,
            });
            let (st, body) = http_json(
                addr,
                token,
                "POST",
                "/api/v1/repos/fleet/monorepo/leases",
                Some(&lease_req),
            )?;
            if st != 201 {
                return Err(format!("POST /leases status={st} body={body}"));
            }
            let v: Value =
                serde_json::from_str(&body).map_err(|e| format!("decode lease json: {e}"))?;
            let id = v["id"]
                .as_str()
                .ok_or_else(|| format!("missing lease id in {body}"))?;
            let (dst, dbody) = http_json(
                addr,
                token,
                "DELETE",
                &format!("/api/v1/repos/fleet/monorepo/leases/{id}"),
                None,
            )?;
            if dst != 200 {
                return Err(format!("DELETE /leases/{id} status={dst} body={dbody}"));
            }
            Ok(2)
        }
        6 => {
            let att_req = json!({
                "check_id": format!("gate-{tid:02}-r{iter}"),
                "base_oid": main_oid,
                "head_oid": head_oid,
                "verdict": "pass",
                "duration_ms": 12,
                "summary": "fleet gate pass",
            });
            let (st, body) = http_json(
                addr,
                token,
                "POST",
                "/api/v1/repos/fleet/monorepo/attestations",
                Some(&att_req),
            )?;
            if st != 201 {
                return Err(format!("POST /attestations status={st} body={body}"));
            }
            Ok(1)
        }
        _ => {
            let (st, body) = http_json(addr, token, "GET", "/api/v1/metrics", None)?;
            if st != 200 {
                return Err(format!("GET /metrics status={st} body={body}"));
            }
            Ok(1)
        }
    }
}

#[test]
fn test_48_way_mixed_fleet_concurrency() {
    const WORKERS: usize = 48;
    const ITERS_PER_WORKER: usize = 8;

    let scratch = ScratchDir::new("48way");
    let data = scratch.path().join("data");
    fs::create_dir_all(&data).unwrap();
    let log_path = scratch.path().join("graftd.log");
    let token = "fleet-admin-token-0001";
    let tokens_path = write_admin_tokens(scratch.path(), token);
    let addr = free_addr();
    let _daemon = Daemon::spawn(addr, &data, &tokens_path, &log_path);

    let (remote, main_oid, change_heads) = seed_fleet_repo(scratch.path(), addr, token);

    // Pre-initialize per-worker local git directories outside the timed section.
    let mut clone_dirs = Vec::with_capacity(WORKERS);
    for tid in 0..WORKERS {
        let dir = scratch.path().join(format!("worker-git-{tid:02}"));
        fs::create_dir_all(&dir).unwrap();
        assert!(git_cmd(&dir, &["init", "-q"]).status.success());
        clone_dirs.push(dir);
    }

    // Background sampler capturing live `overflow_active` peak during the 48-way burst.
    let stop_sampler = Arc::new(AtomicBool::new(false));
    let overflow_peak = Arc::new(AtomicU64::new(0));
    let sampler_stop = Arc::clone(&stop_sampler);
    let sampler_peak = Arc::clone(&overflow_peak);
    let sampler = std::thread::spawn(move || {
        while !sampler_stop.load(Ordering::Relaxed) {
            if let Ok((200, body)) = http_json(addr, token, "GET", "/api/v1/metrics", None)
                && let Ok(v) = serde_json::from_str::<Value>(&body)
                && let Some(ov) = v["runtime"]["overflow_active"].as_u64()
            {
                sampler_peak.fetch_max(ov, Ordering::Relaxed);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    });

    let barrier = Arc::new(Barrier::new(WORKERS));
    let total_reqs = Arc::new(AtomicU64::new(0));
    let http_5xx_client = Arc::new(AtomicU64::new(0));

    let wall_start = Instant::now();
    let mut handles = Vec::with_capacity(WORKERS);
    for (tid, clone_dir) in clone_dirs.into_iter().enumerate() {
        let b = Arc::clone(&barrier);
        let remote = remote.clone();
        let main_oid = main_oid.clone();
        let head_oid = change_heads[tid % change_heads.len()].clone();
        let total_reqs = Arc::clone(&total_reqs);
        let http_5xx_client = Arc::clone(&http_5xx_client);

        handles.push(std::thread::spawn(move || {
            let ctx = WorkerCtx {
                tid,
                addr,
                token,
                remote: &remote,
                clone_dir: &clone_dir,
                main_oid: &main_oid,
                head_oid: &head_oid,
            };
            let mut latencies_us = Vec::with_capacity(ITERS_PER_WORKER);
            let mut errors = Vec::new();
            b.wait();
            for iter in 0..ITERS_PER_WORKER {
                let t0 = Instant::now();
                match run_worker_op(&ctx, iter) {
                    Ok(n) => {
                        total_reqs.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    Err(e) => {
                        if e.contains("status=5") {
                            http_5xx_client.fetch_add(1, Ordering::Relaxed);
                        }
                        errors.push(e);
                    }
                }
                latencies_us.push(t0.elapsed().as_micros() as u64);
            }
            (latencies_us, errors)
        }));
    }

    let mut all_latencies_us = Vec::with_capacity(WORKERS * ITERS_PER_WORKER);
    let mut all_errors = Vec::new();
    for h in handles {
        let (lats, errs) = h.join().expect("worker thread panicked");
        all_latencies_us.extend(lats);
        all_errors.extend(errs);
    }
    let wall_elapsed = wall_start.elapsed();
    stop_sampler.store(true, Ordering::Relaxed);
    sampler.join().expect("sampler thread panicked");

    all_latencies_us.sort_unstable();
    let p50_ms = percentile_ms(&all_latencies_us, 0.50);
    let p95_ms = percentile_ms(&all_latencies_us, 0.95);
    let p99_ms = percentile_ms(&all_latencies_us, 0.99);
    let max_ms = all_latencies_us.last().copied().unwrap_or(0) as f64 / 1000.0;
    let total_ops = all_latencies_us.len() as u64;
    let req_count = total_reqs.load(Ordering::Relaxed);
    let qps = req_count as f64 / wall_elapsed.as_secs_f64().max(0.001);

    let (mst, mbody) =
        http_json(addr, token, "GET", "/api/v1/metrics", None).expect("final metrics");
    assert_eq!(mst, 200, "final metrics status={mst}: {mbody}");
    let metrics: Value = serde_json::from_str(&mbody).expect("parse metrics json");
    let overflow_final = metrics["runtime"]["overflow_active"]
        .as_u64()
        .unwrap_or(999);
    let http_5xx_server = metrics["runtime"]["http_5xx"].as_u64().unwrap_or(999);
    let ov_peak = overflow_peak.load(Ordering::Relaxed);

    eprintln!(
        "FLEET_METRICS: workers={WORKERS} ops={total_ops} http_git_reqs={req_count} \
         elapsed_ms={} qps={qps:.1} p50_ms={p50_ms:.2} p95_ms={p95_ms:.2} \
         p99_ms={p99_ms:.2} max_ms={max_ms:.2} overflow_peak={ov_peak} \
         overflow_final={overflow_final} http_5xx_server={http_5xx_server} \
         http_5xx_client={}",
        wall_elapsed.as_millis(),
        http_5xx_client.load(Ordering::Relaxed)
    );

    assert!(all_errors.is_empty(), "worker errors: {all_errors:?}");
    assert_eq!(http_5xx_client.load(Ordering::Relaxed), 0, "client saw 5xx");
    assert_eq!(http_5xx_server, 0, "server recorded http_5xx");
    assert_eq!(
        ov_peak, 0,
        "expected 0 overflow thread spawns on 48-way burst"
    );
    assert_eq!(overflow_final, 0, "overflow_active did not return to 0");

    // Verify zero panics in daemon log.
    let log_text = fs::read_to_string(&log_path).expect("read graftd.log");
    assert!(
        !log_text.contains("panicked at"),
        "daemon log contains panic:\n{log_text}"
    );

    // Verify WAL/state and Git refs integrity post-burst.
    let (cst, cbody) = http_json(
        addr,
        token,
        "GET",
        "/api/v1/repos/fleet/monorepo/changes",
        None,
    )
    .expect("get changes");
    assert_eq!(cst, 200, "changes status={cst}");
    let changes: Vec<Value> = serde_json::from_str(&cbody).expect("parse changes");
    assert_eq!(
        changes.len(),
        4,
        "expected 4 changes intact, got {}",
        changes.len()
    );

    let (lst, lbody) = http_json(
        addr,
        token,
        "GET",
        "/api/v1/repos/fleet/monorepo/leases",
        None,
    )
    .expect("get leases");
    assert_eq!(lst, 200, "leases status={lst}");
    let leases: Vec<Value> = serde_json::from_str(&lbody).expect("parse leases");
    assert!(
        leases.is_empty(),
        "expected all leases released, remaining={leases:?}"
    );

    let mut total_atts = 0usize;
    for head in &change_heads {
        let (ast, abody) = http_json(
            addr,
            token,
            "GET",
            &format!("/api/v1/repos/fleet/monorepo/attestations?head_oid={head}"),
            None,
        )
        .expect("get attestations");
        assert_eq!(ast, 200, "attestations status={ast}");
        let atts: Vec<Value> = serde_json::from_str(&abody).expect("parse attestations");
        total_atts += atts.len();
    }
    assert_eq!(
        total_atts, WORKERS,
        "expected {WORKERS} persisted attestations across 48 workers, got {total_atts}"
    );

    let final_ls = git_cmd(scratch.path(), &["ls-remote", &remote]);
    assert!(
        final_ls.status.success(),
        "post-burst git ls-remote failed: {}",
        String::from_utf8_lossy(&final_ls.stderr)
    );
}
