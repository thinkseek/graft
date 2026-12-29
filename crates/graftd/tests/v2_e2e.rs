//! Permanent V2 workspace end-to-end proofs exercising the real compiled `graftd` binary
//! across split CP/DP processes, real `git` Smart HTTP v2 pushes/clones, persisted fencing
//! epochs (#14), auto `bundle-uri` (#11), ODB maintenance (#18), offline COB convergence,
//! 2-of-3 quorum failover, and `thinkseek/spawn` `AgentReturn` bundle ingest.

#![forbid(unsafe_code)]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use base64::Engine as _;
use graft_core::federation::{COBKind, FencingToken, KeyPair, QuorumCert, SignedCOB, sign_cob};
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
            "graftd-v2-{prefix}-{}-{}",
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
    fn spawn(args: &[&str], addr: SocketAddr) -> Self {
        let child = Command::new(graftd_bin())
            .args(args)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn graftd");
        let guard = Self { child };
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if let Ok((200, _)) = http_call(addr, "GET", "/healthz", &[], &[]) {
                return guard;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("graftd failed healthz on {addr}");
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, Vec<u8>), String> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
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
    Ok((status, buf[split + 4..].to_vec()))
}

fn post_json(addr: SocketAddr, path: &str, val: &Value) -> (u16, Value) {
    let body = serde_json::to_vec(val).expect("serialize");
    let (code, raw) = http_call(
        addr,
        "POST",
        path,
        &[("Content-Type", "application/json")],
        &body,
    )
    .expect("http post");
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw)}));
    (code, parsed)
}

fn post_json_bearer(addr: SocketAddr, path: &str, token: &str, val: &Value) -> (u16, Value) {
    let body = serde_json::to_vec(val).expect("serialize");
    let auth = format!("Bearer {token}");
    let (code, raw) = http_call(
        addr,
        "POST",
        path,
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth.as_str()),
        ],
        &body,
    )
    .expect("http post");
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw)}));
    (code, parsed)
}

fn get_json(addr: SocketAddr, path: &str) -> (u16, Value) {
    let (code, raw) = http_call(addr, "GET", path, &[], &[]).expect("http get");
    let parsed = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({"raw": String::from_utf8_lossy(&raw)}));
    (code, parsed)
}

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(cwd)
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .args(args)
        .output()
        .expect("run git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn v2_split_cp_dp_real_git_push_quarantine_maintain_bundle_uri_and_land() {
    let scratch = ScratchDir::new("split-e2e");
    let cp_dir = scratch.path().join("cp");
    let dp_dir = scratch.path().join("dp");
    let cp_addr = free_addr();
    let dp_addr = free_addr();
    let token = "split-e2e-internal-secret";

    let _dp = DaemonGuard::spawn(
        &[
            "--role",
            "data-plane",
            "--listen",
            &dp_addr.to_string(),
            "--data-dir",
            dp_dir.to_str().unwrap(),
            "--cp-url",
            &format!("http://{cp_addr}"),
            "--internal-token",
            token,
            "--auth-mode",
            "dev-open",
        ],
        dp_addr,
    );
    let _cp = DaemonGuard::spawn(
        &[
            "--role",
            "control-plane",
            "--listen",
            &cp_addr.to_string(),
            "--data-dir",
            cp_dir.to_str().unwrap(),
            "--dp-url",
            &format!("http://{dp_addr}"),
            "--internal-token",
            token,
            "--auth-mode",
            "dev-open",
            "--maintenance-interval",
            "0",
        ],
        cp_addr,
    );

    let (code, _) = post_json(
        cp_addr,
        "/api/v1/repos",
        &json!({"owner": "nwverse", "name": "split-demo", "default_branch": "main", "mode": "primary"}),
    );
    assert_eq!(code, 201);

    let work = scratch.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let remote_url = format!("http://{dp_addr}/nwverse/split-demo.git");
    run_git(&work, &["init", "-b", "main"]);
    run_git(&work, &["config", "user.name", "graft-v2"]);
    run_git(&work, &["config", "user.email", "v2@localhost"]);
    fs::write(work.join("README.md"), "base\n").unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "initial base"]);
    run_git(&work, &["remote", "add", "origin", &remote_url]);
    run_git(&work, &["push", "-u", "origin", "main"]);

    // Feature push creates a change via real pre-receive/hook CP<->DP RPC.
    run_git(&work, &["checkout", "-b", "feat/demo"]);
    fs::write(work.join("feature.txt"), "hello rust graft\n").unwrap();
    run_git(&work, &["add", "feature.txt"]);
    run_git(&work, &["commit", "-m", "add feature"]);
    run_git(&work, &["push", "origin", "feat/demo"]);

    let (code, pulls) = get_json(cp_addr, "/api/v1/repos/nwverse/split-demo/pulls");
    assert_eq!(code, 200);
    let arr = pulls.as_array().expect("pulls array");
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["mergeability"]["kind"], "clean");

    // Land change #1 onto main.
    let (code, landed) = post_json(
        cp_addr,
        "/api/v1/repos/nwverse/split-demo/pulls/1/land",
        &json!({}),
    );
    assert_eq!(code, 200, "land failed: {landed}");
    assert_eq!(landed["state"], "merged");

    // #11 + #18: run maintenance -> generates static bundle-uri -> real git clone with bundleURI=true.
    let (code, maint) = post_json(
        cp_addr,
        "/api/v1/repos/nwverse/split-demo/maintenance",
        &json!({"refresh_bundle": true}),
    );
    assert_eq!(code, 200, "maintain failed: {maint}");
    assert!(maint["bundle_bytes"].as_u64().unwrap_or(0) > 0);
    assert!(
        maint["bundle_uri"]
            .as_str()
            .unwrap_or("")
            .contains("/bundles/list")
    );

    let clone_dir = scratch.path().join("bundle-clone");
    run_git(
        scratch.path(),
        &[
            "-c",
            "transfer.bundleURI=true",
            "clone",
            &remote_url,
            clone_dir.to_str().unwrap(),
        ],
    );
    assert_eq!(
        fs::read_to_string(clone_dir.join("feature.txt")).unwrap(),
        "hello rust graft\n"
    );
}

#[test]
fn v2_issue_14_federation_cob_quorum_failover_and_spawn_bundle_ingest() {
    let scratch = ScratchDir::new("fed-e2e");
    let data_dir = scratch.path().join("node-a");
    let addr = free_addr();

    let kp1 = KeyPair::from_seed([0x11; 32]).unwrap();
    let kp2 = KeyPair::from_seed([0x22; 32]).unwrap();
    let kp3 = KeyPair::from_seed([0x33; 32]).unwrap();
    let rogue = KeyPair::from_seed([0x99; 32]).unwrap();

    // Security-gate config (protected_paths) requires Maintainer+, so create
    // this repo with an admin bearer token even though the daemon runs in
    // dev-open for the federation flows below.
    let admin_token = "v2-fed-admin-token-0001";
    let tokens_path = scratch.path().join("tokens.json");
    let token_sha = hex_lower(&Sha256::digest(admin_token.as_bytes()));
    fs::write(
        &tokens_path,
        serde_json::to_vec_pretty(&json!([{
            "id": "tok-admin",
            "token_sha256": token_sha,
            "principal": {"kind": "human", "login": "fed-admin", "role": "admin"},
            "role": "admin",
            "repos": [],
            "status": "active",
            "created_at": "2026-01-01T00:00:00Z"
        }]))
        .unwrap(),
    )
    .unwrap();

    let mut node = DaemonGuard::spawn(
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
        ],
        addr,
    );

    let create_body = serde_json::to_vec(&json!({
        "owner": "nwverse", "name": "fed-demo", "default_branch": "main", "mode": "primary",
        // This dev-open federation test bootstraps the `.graft/delegates.json`
        // trust root itself; opt out of the generic `.graft/` protected default
        // via an explicit set (the federation/quorum behaviour under test is
        // independent of RBAC).
        "protected_paths": ["docs/SUPER_RULES.md"]
    }))
    .unwrap();
    let auth_header = format!("Bearer {admin_token}");
    let (code, create_raw) = http_call(
        addr,
        "POST",
        "/api/v1/repos",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", auth_header.as_str()),
        ],
        &create_body,
    )
    .expect("create fed-demo");
    assert_eq!(
        code,
        201,
        "create fed-demo: {}",
        String::from_utf8_lossy(&create_raw)
    );

    let work = scratch.path().join("work");
    fs::create_dir_all(work.join(".graft")).unwrap();
    let git_url = format!("http://{addr}/nwverse/fed-demo.git");
    run_git(&work, &["init", "-b", "main"]);
    run_git(&work, &["config", "user.name", "fed-v2"]);
    run_git(&work, &["config", "user.email", "fed@localhost"]);
    fs::write(
        work.join(".graft/delegates.json"),
        json!({
            "version": 1,
            "quorum": 2,
            "sequencer_pub_key": kp1.pub_key_hex(),
            "delegates": [
                {"id": "d1", "pub_key": kp1.pub_key_hex(), "roles": ["delegate", "sequencer", "attester"]},
                {"id": "d2", "pub_key": kp2.pub_key_hex(), "roles": ["delegate", "sequencer", "attester"]},
                {"id": "d3", "pub_key": kp3.pub_key_hex(), "roles": ["delegate", "attester"]}
            ]
        })
        .to_string(),
    )
    .unwrap();
    run_git(&work, &["add", "."]);
    run_git(&work, &["commit", "-m", "trusted delegates"]);
    let base_oid = run_git(&work, &["rev-parse", "HEAD"]);
    run_git(&work, &["remote", "add", "origin", &git_url]);
    let push_auth = format!("http.extraHeader=Authorization: Bearer {admin_token}");
    run_git(&work, &["-c", &push_auth, "push", "-u", "origin", "main"]);

    // Worker creates real Git bundle and delivers via /api/v1/spawn/.../ingest-bundle.
    run_git(&work, &["checkout", "-b", "spawn-task-7"]);
    fs::write(work.join("agent.rs"), "pub fn ok() -> bool { true }\n").unwrap();
    run_git(&work, &["add", "agent.rs"]);
    run_git(&work, &["commit", "-m", "spawn task 7"]);
    let head_oid = run_git(&work, &["rev-parse", "HEAD"]);
    let bundle_path = scratch.path().join("task-7.bundle");
    run_git(
        &work,
        &[
            "bundle",
            "create",
            bundle_path.to_str().unwrap(),
            &format!("{base_oid}..HEAD"),
        ],
    );
    let bundle_bytes = fs::read(&bundle_path).unwrap();
    let bundle_sha = hex_lower(&Sha256::digest(&bundle_bytes));
    let bundle_b64 = base64::engine::general_purpose::STANDARD.encode(&bundle_bytes);

    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "nwverse/fed-demo".to_string(),
        id: "spawn-7".to_string(),
        seq: 5,
        author_pub_key: String::new(),
        author_id: "d1".to_string(),
        timestamp: graft_core::Timestamp::now_utc(),
        payload: json!({
            "base_oid": base_oid,
            "change_id": "spawn-7",
            "head_oid": head_oid,
            "source_ref": "refs/changes/spawn-7/head",
            "target_branch": "main",
            "title": "spawn task 7"
        }),
        signature: String::new(),
    };
    sign_cob(&mut cob, &kp1).unwrap();

    let (code, ingested) = post_json_bearer(
        addr,
        "/api/v1/spawn/repos/nwverse/fed-demo/ingest-bundle",
        admin_token,
        &json!({
            "owner": "nwverse",
            "name": "fed-demo",
            "task_id": "7",
            "title": "spawn task 7",
            "target_branch": "main",
            "base_oid": base_oid,
            "head_oid": head_oid,
            "bundle_sha256": bundle_sha,
            "bundle_base64": bundle_b64,
            "authority": FencingToken {
                node_id: "n252".to_string(),
                boot_id: "boot-1".to_string(),
                lease_epoch: 5,
            },
            "actor": "spawn-worker",
            "signed_change": cob
        }),
    );
    assert_eq!(code, 201, "spawn ingest failed: {ingested}");
    assert_eq!(ingested["fencing_verdict"]["kind"], "accepted");
    assert_eq!(ingested["change"]["mergeability"]["kind"], "clean");
    assert_eq!(ingested["cob_ref"], "refs/graft/cob/change/spawn-7");

    // Forged attestation by unauthorized key must be rejected (HTTP 403).
    let mut forged = SignedCOB {
        version: 1,
        kind: COBKind::Attestation,
        repo: "nwverse/fed-demo".to_string(),
        id: "forged-1".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "rogue".to_string(),
        timestamp: graft_core::Timestamp::now_utc(),
        payload: json!({"change_id": "spawn-7", "head_oid": head_oid, "verdict": "pass"}),
        signature: String::new(),
    };
    sign_cob(&mut forged, &rogue).unwrap();
    let (code, _) = post_json_bearer(
        addr,
        "/api/v1/spawn/repos/nwverse/fed-demo/attest",
        admin_token,
        &serde_json::to_value(&forged).unwrap(),
    );
    assert_eq!(code, 403);

    // 2-of-3 QuorumCert failover advances persisted term to 10; restart daemon and prove #14 fences epoch 9.
    let mut cert = QuorumCert {
        repo: "nwverse/fed-demo".to_string(),
        term: 10,
        node_id: "n199".to_string(),
        boot_id: "boot-2".to_string(),
        leader_pub_key: kp2.pub_key_hex(),
        issued_at: graft_core::Timestamp::now_utc(),
        signatures: std::collections::BTreeMap::new(),
    };
    cert.sign(&kp1);
    cert.sign(&kp2);
    let (code, fail_res) = post_json_bearer(
        addr,
        "/api/v1/federation/repos/nwverse/fed-demo/failover",
        admin_token,
        &serde_json::to_value(&cert).unwrap(),
    );
    assert_eq!(code, 200, "failover failed: {fail_res}");
    assert_eq!(fail_res["failover"]["persisted_term"], 10);

    // Cross-repository QuorumCert replay: a cert validly signed by the same
    // delegates for o/other (or with an empty repo) must be rejected on
    // nwverse/fed-demo BEFORE DP failover is applied.
    for foreign_repo in ["nwverse/other", ""] {
        let mut foreign = QuorumCert {
            repo: foreign_repo.to_string(),
            term: 11,
            node_id: "n199".to_string(),
            boot_id: "boot-2".to_string(),
            leader_pub_key: kp2.pub_key_hex(),
            issued_at: graft_core::Timestamp::now_utc(),
            signatures: std::collections::BTreeMap::new(),
        };
        foreign.sign(&kp1);
        foreign.sign(&kp2);
        let (code, replay_res) = post_json_bearer(
            addr,
            "/api/v1/federation/repos/nwverse/fed-demo/failover",
            admin_token,
            &serde_json::to_value(&foreign).unwrap(),
        );
        assert_eq!(
            code, 403,
            "foreign-repo cert {foreign_repo:?} must be rejected: {replay_res}"
        );
    }

    // Restart graftd process against the same data_dir (#14 persistence check).
    drop(node);
    let restarted_addr = free_addr();
    node = DaemonGuard::spawn(
        &[
            "--role",
            "all-in-one",
            "--listen",
            &restarted_addr.to_string(),
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--auth-mode",
            "dev-open",
            "--maintenance-interval",
            "0",
        ],
        restarted_addr,
    );
    let (code, stale_res) = post_json(
        restarted_addr,
        "/api/v1/spawn/repos/nwverse/fed-demo/ingest-bundle",
        &json!({
            "owner": "nwverse",
            "name": "fed-demo",
            "task_id": "8",
            "base_oid": base_oid,
            "head_oid": head_oid,
            "bundle_sha256": bundle_sha,
            "bundle_base64": bundle_b64,
            "authority": FencingToken {
                node_id: "n252".to_string(),
                boot_id: "boot-1".to_string(),
                lease_epoch: 9,
            }
        }),
    );
    assert_eq!(
        code, 409,
        "stale epoch after restart must be fenced: {stale_res}"
    );
    drop(node);
}
