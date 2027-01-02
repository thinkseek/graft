mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use graft_cp::{ControlPlane, RawHttpRequest, Store, serve};

use common::MockDp;

struct Harness {
    addr: SocketAddr,
    _server: graft_cp::BoundServer,
    cp: Arc<ControlPlane>,
    dp: Arc<MockDp>,
    dir: PathBuf,
}

impl Harness {
    fn start(token: &str, fallback: Option<graft_cp::FallbackHandler>) -> Self {
        let mut dir = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("graft-cp-e2e-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir).unwrap());
        let dp = MockDp::new();
        let cp = Arc::new(ControlPlane::new(store, dp.clone(), token, "control-plane"));
        let server = serve(cp.clone(), "127.0.0.1:0", fallback).unwrap();
        let addr = server.addr;
        Self {
            addr,
            _server: server,
            cp,
            dp,
            dir,
        }
    }

    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> RawResponse {
        raw_request(self.addr, method, path, headers, body)
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct RawResponse {
    status: u16,
    body: Vec<u8>,
}

fn raw_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawResponse {
    let mut stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_start = if head_end < raw.len() {
        head_end + 4
    } else {
        raw.len()
    };
    RawResponse {
        status,
        body: raw[body_start..].to_vec(),
    }
}

fn json_body(resp: &RawResponse) -> serde_json::Value {
    serde_json::from_slice(&resp.body).unwrap()
}

#[test]
fn healthz_and_repo_crud() {
    let h = Harness::start("secret", None);
    let r = h.request("GET", "/healthz", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r)["role"], "control-plane");

    let r = h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r","mode":"primary"}"#,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));

    let r = h.request("GET", "/api/v1/repos/o/r", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r)["owner"], "o");

    let r = h.request("GET", "/api/v1/repos", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r).as_array().unwrap().len(), 1);

    // Duplicate create -> 409.
    let r = h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r"}"#,
    );
    assert_eq!(r.status, 409);
}

#[test]
fn change_radar_train_land_flow() {
    let h = Harness::start("", None);
    h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r","mode":"primary"}"#,
    );
    let body = br#"{"title":"first","source_ref":"refs/heads/a","head_oid":"1111111111111111111111111111111111111111"}"#;
    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/changes",
        &[("Content-Type", "application/json")],
        body,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let num = json_body(&r)["number"].as_i64().unwrap();
    assert_eq!(num, 1);

    let r = h.request("GET", "/api/v1/repos/o/r/changes", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r).as_array().unwrap().len(), 1);

    let r = h.request("GET", "/api/v1/repos/o/r/changes/1", &[], &[]);
    assert_eq!(r.status, 200);
    assert!(json_body(&r)["change"]["number"].is_i64());

    let r = h.request("GET", "/api/v1/repos/o/r/radar", &[], &[]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r)["repo"], "o/r");

    let r = h.request("GET", "/api/v1/repos/o/r/train", &[], &[]);
    assert_eq!(r.status, 200);
    assert!(json_body(&r)["entries"].is_array());

    // Land with actor header.
    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/changes/1/land",
        &[("X-Graft-Actor", "tester")],
        &[],
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r)["state"], "merged");

    // Persona adapter.
    let r = h.request("GET", "/api/v1/persona/repos/o/r/pulls/1", &[], &[]);
    assert_eq!(r.status, 200);
    let p = json_body(&r);
    assert_eq!(p["number"], "1");
    assert_eq!(p["state"], "merged");
    assert_eq!(p["mergeable"], "clean");

    // Persona collection endpoint.
    let r = h.request("GET", "/api/v1/persona/repos/o/r/pulls", &[], &[]);
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r).as_array().unwrap().len(), 1);

    // Every Git operation was delegated to the Data Plane client (no git in CP).
    let calls = h.dp.calls.lock().unwrap().clone();
    assert!(calls.contains(&"ensure_repo".to_string()));
    assert!(calls.contains(&"batch_merge_tree".to_string()));
    assert!(calls.contains(&"land".to_string()));
}

#[test]
fn patch_state_allows_closed_reopen_but_merged_is_absorbing() {
    let h = Harness::start("", None);
    let created = h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r","mode":"primary"}"#,
    );
    assert_eq!(created.status, 201);

    let created = h.request(
        "POST",
        "/api/v1/repos/o/r/changes",
        &[("Content-Type", "application/json")],
        br#"{"title":"reopen","source_ref":"refs/heads/a","head_oid":"1111111111111111111111111111111111111111"}"#,
    );
    assert_eq!(created.status, 201);
    assert_eq!(json_body(&created)["number"], 1);

    let closed = h.request(
        "PATCH",
        "/api/v1/repos/o/r/changes/1",
        &[("Content-Type", "application/json")],
        br#"{"state":"closed"}"#,
    );
    assert_eq!(closed.status, 200);
    assert_eq!(json_body(&closed)["state"], "closed");

    let reopened = h.request(
        "PATCH",
        "/api/v1/repos/o/r/changes/1",
        &[("Content-Type", "application/json")],
        br#"{"state":"open"}"#,
    );
    assert_eq!(
        reopened.status, 200,
        "Closed -> Open reopen must be allowed"
    );
    assert_eq!(json_body(&reopened)["state"], "open");

    let landed = h.request("POST", "/api/v1/repos/o/r/changes/1/land", &[], &[]);
    assert_eq!(landed.status, 200);
    assert_eq!(json_body(&landed)["state"], "merged");

    for patch in [
        br#"{"state":"open"}"#.as_slice(),
        br#"{"state":"closed"}"#.as_slice(),
    ] {
        let resp = h.request(
            "PATCH",
            "/api/v1/repos/o/r/changes/1",
            &[("Content-Type", "application/json")],
            patch,
        );
        assert_eq!(resp.status, 409, "Merged is absorbing: {:?}", resp.body);
    }
    let after = h.request("GET", "/api/v1/repos/o/r/changes/1", &[], &[]);
    assert_eq!(after.status, 200);
    assert_eq!(json_body(&after)["change"]["state"], "merged");
}

#[test]
fn lease_conflict_and_release() {
    let h = Harness::start("", None);
    h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r"}"#,
    );
    let lease = br#"{"scope_kind":"issue","scope_value":"42","holder":{"kind":"human","login":"a"},"ttl_seconds":3600}"#;
    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/leases",
        &[("Content-Type", "application/json")],
        lease,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let id = json_body(&r)["id"].as_str().unwrap().to_string();

    let conflict =
        br#"{"scope_kind":"issue","scope_value":"42","holder":{"kind":"human","login":"b"}}"#;
    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/leases",
        &[("Content-Type", "application/json")],
        conflict,
    );
    assert_eq!(r.status, 409);
    assert!(json_body(&r)["holder"].is_object());

    // Same holder renews.
    let renew =
        br#"{"scope_kind":"issue","scope_value":"42","holder":{"kind":"human","login":"a"}}"#;
    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/leases",
        &[("Content-Type", "application/json")],
        renew,
    );
    assert_eq!(r.status, 201);

    let r = h.request("GET", "/api/v1/repos/o/r/leases", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r).as_array().unwrap().len(), 1);

    let r = h.request(
        "DELETE",
        &format!("/api/v1/repos/o/r/leases/{id}"),
        &[],
        &[],
    );
    assert_eq!(r.status, 200);
}

#[test]
fn artifact_put_get_and_attestation() {
    let h = Harness::start("", None);
    h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r"}"#,
    );
    let data = b"hello artifact bytes";
    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/artifacts?filename=a.txt",
        &[("Content-Type", "text/plain")],
        data,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let digest = json_body(&r)["digest"].as_str().unwrap().to_string();

    let path = format!("/api/v1/repos/o/r/artifacts/{digest}");
    let r = h.request("GET", &path, &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, data);

    let r = h.request("GET", "/api/v1/repos/o/r/artifacts", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r).as_array().unwrap().len(), 1);

    // Attestation via check-runs: stale policy_hash must be rejected with 412,
    // and live policy_hash accepted with 201.
    let head = "1111111111111111111111111111111111111111";
    let stale_att = serde_json::to_vec(&serde_json::json!({
        "check_id": "ci",
        "head_oid": head,
        "base_oid": "b",
        "verdict": "pass",
        "policy_hash": "p",
    }))
    .unwrap();
    let r = h.request(
        "POST",
        &format!("/api/v1/repos/o/r/commits/{head}/check-runs"),
        &[("Content-Type", "application/json")],
        &stale_att,
    );
    assert_eq!(r.status, 412, "{}", String::from_utf8_lossy(&r.body));

    let pol = h.request("GET", "/api/v1/repos/o/r/policy", &[], &[]);
    assert_eq!(pol.status, 200);
    let live_hash = json_body(&pol)["policy"]["policy_hash"]
        .as_str()
        .unwrap()
        .to_string();
    let att = serde_json::to_vec(&serde_json::json!({
        "check_id": "ci",
        "head_oid": head,
        "base_oid": "b",
        "verdict": "pass",
        "policy_hash": live_hash,
    }))
    .unwrap();
    let r = h.request(
        "POST",
        &format!("/api/v1/repos/o/r/commits/{head}/check-runs"),
        &[("Content-Type", "application/json")],
        &att,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let r = h.request(
        "GET",
        &format!("/api/v1/repos/o/r/commits/{head}/check-runs"),
        &[],
        &[],
    );
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r)["check_runs"].as_array().unwrap().len(), 1);

    // Collection endpoint returns the raw attestation list.
    let r = h.request("GET", "/api/v1/repos/o/r/attestations", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r).as_array().unwrap().len(), 1);
}

#[test]
fn shadow_sync_status_report_and_maintenance() {
    use graft_core::model::{PrincipalKind, Role};
    let h = Harness::start("", None);
    h.cp.tokens
        .try_register_raw(
            "tok-admin",
            "admin-e2e",
            "admin",
            PrincipalKind::Human,
            Role::Admin,
            Vec::new(),
        )
        .unwrap();
    let r = h.request(
        "POST",
        "/api/v1/repos",
        &[
            ("Content-Type", "application/json"),
            ("Authorization", "Bearer admin-e2e"),
        ],
        br#"{"owner":"o","name":"r","upstream_url":"https://github.com/o/r.git","mode":"shadow_read_only"}"#,
    );
    assert_eq!(r.status, 201, "{}", String::from_utf8_lossy(&r.body));
    let auth = [("Authorization", "Bearer admin-e2e")];
    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/shadow/sync",
        &[("Content-Type", "application/json"), auth[0]],
        br#"{"skip_github_api":true,"max_prs":5}"#,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(json_body(&r)["base_oid"], "b".repeat(40));

    let r = h.request("GET", "/api/v1/repos/o/r/shadow/status", &[auth[0]], &[]);
    assert_eq!(r.status, 200);
    let r = h.request("GET", "/api/v1/repos/o/r/shadow/report", &[auth[0]], &[]);
    assert_eq!(r.status, 200);
    assert!(json_body(&r)["samples_count"].as_i64().unwrap() >= 1);

    let r = h.request(
        "POST",
        "/api/v1/repos/o/r/maintenance",
        &[("Content-Type", "application/json"), auth[0]],
        br#"{"artifact_max_age_seconds":3600,"refresh_bundle":true}"#,
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

#[test]
fn internal_routes_require_token() {
    let h = Harness::start("tok", None);
    let body = br#"{"owner":"o","name":"r","service":"git","actor":"a","view":"read"}"#;
    let r = h.request(
        "POST",
        "/internal/cp/authorize",
        &[("Content-Type", "application/json")],
        body,
    );
    assert_eq!(r.status, 403);
    let r = h.request(
        "POST",
        "/internal/cp/authorize",
        &[
            ("Content-Type", "application/json"),
            ("X-Graft-Internal-Token", "tok"),
        ],
        body,
    );
    // Repo does not exist -> allowed false but HTTP 200.
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r)["allowed"], false);

    h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r"}"#,
    );
    let r = h.request(
        "POST",
        "/internal/cp/authorize",
        &[
            ("Content-Type", "application/json"),
            ("X-Graft-Internal-Token", "tok"),
        ],
        body,
    );
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r)["allowed"], true);

    let hook = br#"{"kind":"post-receive","repo":"o/r","actor":"a","updates":[]}"#;
    let r = h.request(
        "POST",
        "/internal/cp/hook",
        &[
            ("Content-Type", "application/json"),
            ("X-Graft-Internal-Token", "tok"),
        ],
        hook,
    );
    assert_eq!(r.status, 200);
    assert_eq!(json_body(&r)["allowed"], true);
}

#[test]
fn sse_streams_connected_and_events() {
    let h = Harness::start("", None);
    h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r"}"#,
    );
    let mut stream = TcpStream::connect(h.addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = "GET /api/v1/repos/o/r/events HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if String::from_utf8_lossy(&buf).contains("connected") {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.contains("200 OK"), "{text}");
    assert!(text.contains("text/event-stream"), "{text}");
    assert!(text.contains("connected to o/r"), "{text}");
}

#[test]
fn fallback_handler_mounts_dp_routes_and_unknown_404() {
    let fallback: graft_cp::FallbackHandler = Arc::new(|stream, req: &RawHttpRequest| {
        if req.method == "GET" && req.target == "/dp/hello" {
            let body = b"pong";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
            true
        } else {
            false
        }
    });
    let h = Harness::start("tok", Some(fallback));
    let r = h.request("GET", "/dp/hello", &[], &[]);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"pong");

    let r = h.request("GET", "/no/such/route", &[], &[]);
    assert_eq!(r.status, 404);

    // CP route still wins.
    let r = h.request("GET", "/healthz", &[], &[]);
    assert_eq!(r.status, 200);
}

#[test]
fn oversized_api_body_returns_http_413() {
    let h = Harness::start("tok", None);
    let mut stream = TcpStream::connect(h.addr).unwrap();
    let req = "POST /api/v1/repos HTTP/1.1\r\nHost: localhost\r\nContent-Length: 73400320\r\nConnection: close\r\n\r\n";
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    assert!(
        raw.starts_with("HTTP/1.1 413 Payload Too Large"),
        "expected explicit 413, got: {raw}"
    );
    assert!(raw.contains("request body too large"), "{raw}");
}

#[test]
fn repo_patch_persists_normalized_scan_exclude_globs_and_updates_policy_hash() {
    let h = Harness::start("", None);
    let created = h.request(
        "POST",
        "/api/v1/repos",
        &[("Content-Type", "application/json")],
        br#"{"owner":"o","name":"r","mode":"primary"}"#,
    );
    assert_eq!(created.status, 201);

    let base_pol = h.request("GET", "/api/v1/repos/o/r/policy", &[], &[]);
    assert_eq!(base_pol.status, 200);
    let base_hash = json_body(&base_pol)["policy"]["policy_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(
        json_body(&base_pol)["policy"]["scan_exclude_globs"],
        serde_json::json!([])
    );

    // Unsorted, duplicated, whitespace-padded, and empty globs normalize
    // deterministically (trim, drop empty, sort, dedup).
    let patched = h.request(
        "PATCH",
        "/api/v1/repos/o/r",
        &[("Content-Type", "application/json")],
        br#"{"scan_exclude_globs":["  tests/**  ","fixtures/**","tests/**","","  "]} "#,
    );
    assert_eq!(
        patched.status,
        200,
        "{}",
        String::from_utf8_lossy(&patched.body)
    );
    assert_eq!(
        json_body(&patched)["scan_exclude_globs"],
        serde_json::json!(["fixtures/**", "tests/**"])
    );
    assert_eq!(
        h.cp.store.get_repo("o", "r").unwrap().scan_exclude_globs,
        vec!["fixtures/**".to_string(), "tests/**".to_string()]
    );

    // Effective TrustedPolicy exposes the normalized globs and the policy_hash
    // changes accordingly.
    let pol = h.request("GET", "/api/v1/repos/o/r/policy", &[], &[]);
    assert_eq!(pol.status, 200);
    let pol_body = json_body(&pol);
    assert_eq!(
        pol_body["policy"]["scan_exclude_globs"],
        serde_json::json!(["fixtures/**", "tests/**"])
    );
    let patched_hash = pol_body["policy"]["policy_hash"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(patched_hash, base_hash);

    // Control characters in any glob are rejected with HTTP 400 and leave the
    // persisted config untouched.
    for bad in [
        br#"{"scan_exclude_globs":["ok/**","bad\u0000glob"]}"#.as_slice(),
        br#"{"scan_exclude_globs":["bad\rglob"]}"#.as_slice(),
        br#"{"scan_exclude_globs":["bad\nglob"]}"#.as_slice(),
    ] {
        let resp = h.request(
            "PATCH",
            "/api/v1/repos/o/r",
            &[("Content-Type", "application/json")],
            bad,
        );
        assert_eq!(
            resp.status,
            400,
            "expected 400 for {:?}, got {}: {}",
            String::from_utf8_lossy(bad),
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }
    assert_eq!(
        h.cp.store.get_repo("o", "r").unwrap().scan_exclude_globs,
        vec!["fixtures/**".to_string(), "tests/**".to_string()]
    );

    // An explicit empty array cleanly clears exclusions and restores the
    // baseline policy hash.
    let cleared = h.request(
        "PATCH",
        "/api/v1/repos/o/r",
        &[("Content-Type", "application/json")],
        br#"{"scan_exclude_globs":[]}"#,
    );
    assert_eq!(
        cleared.status,
        200,
        "{}",
        String::from_utf8_lossy(&cleared.body)
    );
    assert!(
        h.cp.store
            .get_repo("o", "r")
            .unwrap()
            .scan_exclude_globs
            .is_empty()
    );
    let cleared_pol = h.request("GET", "/api/v1/repos/o/r/policy", &[], &[]);
    assert_eq!(cleared_pol.status, 200);
    let cleared_body = json_body(&cleared_pol);
    assert_eq!(
        cleared_body["policy"]["scan_exclude_globs"],
        serde_json::json!([])
    );
    assert_eq!(
        cleared_body["policy"]["policy_hash"].as_str().unwrap(),
        base_hash
    );
}
