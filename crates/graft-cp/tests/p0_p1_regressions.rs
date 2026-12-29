mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use base64::Engine;
use graft_core::model::{AuthMode, Principal, PrincipalKind, RepoConfig, Role};
use graft_core::wire::{HookRefUpdate, HookRequest, UpdateRefRequest};
use graft_cp::{ControlPlane, Store, serve};
use sha2::{Digest, Sha256};

use common::MockDp;

struct TestServer {
    addr: SocketAddr,
    _server: graft_cp::BoundServer,
    cp: Arc<ControlPlane>,
    store: Arc<Store>,
    dp: Arc<MockDp>,
    dir: PathBuf,
}

impl TestServer {
    fn start(mode: AuthMode) -> Self {
        // DevOpen tests that exercise unauthenticated local bootstrap must
        // have has_any_token() == false; Strict tests register tokens.
        let register_tokens = matches!(mode, AuthMode::Strict {});
        Self::start_inner(mode, register_tokens)
    }

    fn start_with_tokens(mode: AuthMode) -> Self {
        Self::start_inner(mode, true)
    }

    fn start_inner(mode: AuthMode, register_tokens: bool) -> Self {
        let mut dir = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!("graft-cp-p0p1-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir).unwrap());
        let dp = MockDp::new();
        let cp = Arc::new(
            ControlPlane::new(store.clone(), dp.clone(), "", "control-plane").with_auth_mode(mode),
        );
        if register_tokens {
            cp.tokens
                .try_register_raw(
                    "tok-writer",
                    "writer-secret",
                    "writer",
                    PrincipalKind::Human,
                    Role::Write,
                    Vec::new(),
                )
                .unwrap();
            cp.tokens
                .try_register_raw(
                    "tok-maint",
                    "maint-secret",
                    "maint",
                    PrincipalKind::Human,
                    Role::Maintainer,
                    Vec::new(),
                )
                .unwrap();
            cp.tokens
                .try_register_raw(
                    "tok-admin",
                    "admin-secret",
                    "admin",
                    PrincipalKind::Human,
                    Role::Admin,
                    Vec::new(),
                )
                .unwrap();
        }
        let server = serve(cp.clone(), "127.0.0.1:0", None).unwrap();
        let addr = server.addr;
        Self {
            addr,
            _server: server,
            cp,
            store,
            dp,
            dir,
        }
    }

    fn call(
        &self,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        let bytes = body
            .map(|v| serde_json::to_vec(v).unwrap())
            .unwrap_or_default();
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
            self.addr,
            bytes.len()
        );
        if let Some(tok) = token {
            head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
        }
        head.push_str("\r\n");
        let mut stream = TcpStream::connect(self.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(&bytes).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let head_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(raw.len());
        let head_txt = String::from_utf8_lossy(&raw[..head_end]);
        let status = head_txt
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
        let value = serde_json::from_slice(&raw[body_start..]).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&raw[body_start..]).to_string())
        });
        (status, value)
    }

    fn call_raw(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (u16, String) {
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr,
            body.len()
        );
        for (k, v) in headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        let mut stream = TcpStream::connect(self.addr).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream.write_all(head.as_bytes()).unwrap();
        stream.write_all(body).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let head_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap_or(raw.len());
        let head_txt = String::from_utf8_lossy(&raw[..head_end]);
        let status = head_txt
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
        (
            status,
            String::from_utf8_lossy(&raw[body_start..]).to_string(),
        )
    }

    fn create_repo(&self, owner: &str, name: &str) {
        let (code, body) = self.call(
            "POST",
            "/api/v1/repos",
            Some("admin-secret"),
            Some(&serde_json::json!({
                "owner": owner,
                "name": name,
                "mode": "primary"
            })),
        );
        assert_eq!(code, 201, "create repo failed: {body}");
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn create_change_cannot_forge_merged_or_overwrite_existing() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "r");

    let (code, created) = srv.call(
        "POST",
        "/api/v1/repos/o/r/changes",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "title": "legit",
            "source_ref": "refs/heads/a",
            "head_oid": "1111111111111111111111111111111111111111"
        })),
    );
    assert_eq!(code, 201, "create change: {created}");
    assert_eq!(created["number"], 1);
    assert_eq!(created["state"], "open");

    // Forging state=merged (plus server-managed fields) is rejected.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/r/changes",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "title": "evil",
            "source_ref": "refs/heads/b",
            "head_oid": "2222222222222222222222222222222222222222",
            "state": "merged",
            "merged_commit_oid": "d".repeat(40),
            "train_position": 5,
            "speculative_tree_oid": "t".repeat(40),
            "speculative_commit_oid": "c".repeat(40),
            "train_evicted_head_oid": "e".repeat(40)
        })),
    );
    assert_eq!(code, 400, "state=merged must be rejected: {body}");

    // Overwriting existing change #1 via POST /changes is rejected.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/r/changes",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "number": 1,
            "title": "hijacked",
            "source_ref": "refs/heads/a",
            "head_oid": "1111111111111111111111111111111111111111",
            "state": "open"
        })),
    );
    assert_eq!(code, 400, "POST /changes must reject caller number: {body}");
    let (code, current) = srv.call(
        "GET",
        "/api/v1/repos/o/r/changes/1",
        Some("writer-secret"),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(current["change"]["title"], "legit");
    assert_eq!(current["change"]["state"], "open");
    assert!(current["change"]["merged_commit_oid"].is_null());
    let (code, list) = srv.call(
        "GET",
        "/api/v1/repos/o/r/changes",
        Some("writer-secret"),
        None,
    );
    assert_eq!(code, 200);
    assert_eq!(list.as_array().unwrap().len(), 1);

    // Server-managed fields in an otherwise valid create are stripped.
    let (code, sanitized) = srv.call(
        "POST",
        "/api/v1/repos/o/r/changes",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "title": "sanitized",
            "source_ref": "refs/heads/c",
            "head_oid": "3333333333333333333333333333333333333333",
            "merged_commit_oid": "d".repeat(40),
            "train_position": 5,
            "speculative_tree_oid": "t".repeat(40),
            "speculative_commit_oid": "c".repeat(40),
            "train_evicted_head_oid": "e".repeat(40)
        })),
    );
    assert_eq!(code, 201, "sanitized create: {sanitized}");
    assert!(sanitized["merged_commit_oid"].is_null());
    assert_eq!(sanitized["train_position"].as_i64().unwrap_or(0), 0);
    assert!(sanitized["speculative_tree_oid"].is_null());
    assert!(sanitized["speculative_commit_oid"].is_null());
    assert!(sanitized["train_evicted_head_oid"].is_null());
}

#[test]
fn attestation_client_future_pass_cannot_override_later_fail() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    srv.create_repo("o", "att");
    let head = "h".repeat(40);
    let base = "b".repeat(40);
    let (code, pass) = srv.call(
        "POST",
        "/api/v1/repos/o/att/attestations",
        None,
        Some(&serde_json::json!({
            "check_id": "ci",
            "head_oid": head,
            "base_oid": base,
            "verdict": "pass",
            "policy_hash": "",
            "recorded_at": "9999-01-01T00:00:00Z"
        })),
    );
    assert_eq!(code, 201, "pass attestation: {pass}");
    let recorded = pass["recorded_at"].as_str().unwrap();
    assert!(
        !recorded.starts_with("9999"),
        "client future recorded_at must be ignored: {recorded}"
    );
    let (code, fail) = srv.call(
        "POST",
        "/api/v1/repos/o/att/attestations",
        None,
        Some(&serde_json::json!({
            "check_id": "ci",
            "head_oid": head,
            "base_oid": base,
            "verdict": "fail",
            "policy_hash": "",
            "recorded_at": "0001-01-01T00:00:00Z"
        })),
    );
    assert_eq!(code, 201, "fail attestation: {fail}");
    let (code, latest) = srv.call(
        "GET",
        &format!("/api/v1/repos/o/att/attestations?head_oid={head}&base_oid={base}"),
        None,
        None,
    );
    assert_eq!(code, 200);
    let arr = latest.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(
        arr[0]["verdict"], "fail",
        "later Fail must supersede future Pass"
    );
}

#[test]
fn token_creation_rejects_bare_repo_scope() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("victim", "secret");

    let (code, body) = srv.call(
        "POST",
        "/api/v1/auth/tokens",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "login": "evil",
            "role": "write",
            "repos": ["secret"]
        })),
    );
    assert_eq!(code, 400, "bare repo scope must be rejected: {body}");

    let (code, created) = srv.call(
        "POST",
        "/api/v1/auth/tokens",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "login": "scoped",
            "role": "write",
            "repos": ["victim/secret"]
        })),
    );
    assert_eq!(
        code, 201,
        "exact owner/repo scope must be accepted: {created}"
    );
    let scoped = created["token"].as_str().unwrap();
    let (code, repo) = srv.call("GET", "/api/v1/repos/victim/secret", Some(scoped), None);
    assert_eq!(code, 200, "scoped token must access victim/secret: {repo}");
    let (code, _) = srv.call("GET", "/api/v1/repos/victim/other", Some(scoped), None);
    assert_eq!(code, 403, "scoped token must not access other repo");
}

#[test]
fn train_filters_changes_targeting_non_default_branch() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "branch", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();

    let mut c = graft_cp::controlplane::zero_change();
    c.title = "release-only".into();
    c.source_ref = "refs/heads/rel".into();
    c.target_branch = "release".into();
    c.head_oid = "f".repeat(40);
    c.author = Principal {
        kind: PrincipalKind::Human,
        login: "alice".into(),
        ..graft_cp::controlplane::zero_principal()
    };
    let saved = srv.store.upsert_change("o", "branch", c).unwrap();
    assert_eq!(saved.target_branch, "release");

    let simulated = srv.cp.simulate_train("o", "branch").unwrap();
    assert!(
        simulated.entries.is_empty(),
        "release-targeting change must not enter main train: {simulated:?}"
    );
    let materialized = srv.cp.materialize_train("o", "branch").unwrap();
    assert!(
        materialized.entries.is_empty(),
        "release-targeting change must not be materialized on main: {materialized:?}"
    );
    let executed = srv.cp.execute_train("o", "branch", "tester").unwrap();
    assert!(executed.landed_numbers.is_empty());
    assert!(executed.evicted_numbers.is_empty());
    assert!(
        srv.dp
            .update_ref_requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.r#ref != "refs/heads/main" && !r.r#ref.starts_with("refs/graft/train/main/")),
        "release change must not mutate main refs"
    );
    let current = srv.store.get_change("o", "branch", saved.number).unwrap();
    assert_eq!(current.state, graft_core::model::ChangeStateKind::Open);
}

#[test]
fn epoch_watermark_ahead_recovers_on_retry_and_persists() {
    let mut dir = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.push(format!("graft-cp-epoch-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let dp = MockDp::new();
    let cp = ControlPlane::new(store.clone(), dp.clone(), "", "control-plane");
    cp.create_repo(RepoConfig::new("o", "epoch", None)).unwrap();
    assert_eq!(store.current_ref_epoch("o", "epoch").unwrap(), 1);
    // Simulate DP epoch.meta watermark ahead of the CP state.
    dp.stale_epoch_failures.lock().unwrap().push_back(50);
    let (_, _, epoch) = cp
        .create_git_ref(
            "o",
            "epoch",
            "refs/heads/feature",
            &"a".repeat(40),
            Role::Maintainer,
        )
        .unwrap();
    assert_eq!(epoch, 51, "CP must advance past the DP watermark and retry");
    assert_eq!(store.current_ref_epoch("o", "epoch").unwrap(), 51);
    let epochs: Vec<u64> = dp
        .update_ref_requests
        .lock()
        .unwrap()
        .iter()
        .map(|r| r.fencing_epoch)
        .collect();
    assert_eq!(epochs, vec![2, 51]);
    drop(cp);
    drop(store);
    let reopened = Store::open(&dir).unwrap();
    assert_eq!(
        reopened.current_ref_epoch("o", "epoch").unwrap(),
        51,
        "advanced epoch must be durable across Store::open"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_materialize_dp_applies_are_serialized() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    srv.cp
        .create_repo(RepoConfig::new("o", "seq", None))
        .unwrap();
    let mut c = graft_cp::controlplane::zero_change();
    c.title = "seq change".into();
    c.source_ref = "refs/heads/feat".into();
    c.target_branch = "main".into();
    c.head_oid = "f".repeat(40);
    srv.store.upsert_change("o", "seq", c).unwrap();

    #[derive(Default)]
    struct Overlap {
        active: usize,
        overlapped: bool,
    }
    let state = Arc::new((Mutex::new(Overlap::default()), Condvar::new()));
    let hook_state = state.clone();
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.new_oid.chars().all(|ch| ch == '0') {
            return;
        }
        let (lock, cvar) = &*hook_state;
        let mut guard = lock.lock().unwrap();
        guard.active += 1;
        if guard.active > 1 {
            guard.overlapped = true;
            cvar.notify_all();
        } else {
            let (mut g, _) = cvar
                .wait_timeout(guard, Duration::from_millis(120))
                .unwrap();
            if g.active > 1 {
                g.overlapped = true;
            }
            guard = g;
            drop(guard);
            let mut g = lock.lock().unwrap();
            g.active = g.active.saturating_sub(1);
            return;
        }
        guard.active = guard.active.saturating_sub(1);
        cvar.notify_all();
    }));

    let cp = srv.cp.clone();
    std::thread::scope(|scope| {
        let t1 = scope.spawn(|| cp.materialize_train("o", "seq"));
        let t2 = scope.spawn(|| cp.materialize_train("o", "seq"));
        t1.join().unwrap().unwrap();
        t2.join().unwrap().unwrap();
    });
    let guard = state.0.lock().unwrap();
    assert!(
        !guard.overlapped,
        "concurrent materialize DP applies overlapped without epoch-lock serialization"
    );
}

#[test]
fn concurrent_close_is_preserved_across_train_materialization() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    srv.cp
        .create_repo(RepoConfig::new("o", "close", None))
        .unwrap();
    let mut c = graft_cp::controlplane::zero_change();
    c.title = "to close".into();
    c.source_ref = "refs/heads/feat".into();
    c.target_branch = "main".into();
    c.head_oid = "f".repeat(40);
    let saved = srv.store.upsert_change("o", "close", c).unwrap();
    let number = saved.number;

    let store_cb = srv.store.clone();
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.r#ref.starts_with("refs/graft/train/")
            && !req.new_oid.chars().all(|ch| ch == '0')
            && let Ok(mut current) = store_cb.get_change("o", "close", number)
        {
            current.state = graft_core::model::ChangeStateKind::Closed;
            let _ = store_cb.upsert_change("o", "close", current);
        }
    }));

    let report = srv.cp.materialize_train("o", "close").unwrap();
    assert!(
        report.entries.is_empty(),
        "closed change must be skipped: {report:?}"
    );
    let current = srv.store.get_change("o", "close", number).unwrap();
    assert_eq!(
        current.state,
        graft_core::model::ChangeStateKind::Closed,
        "stale train snapshot must not resurrect Closed back to Open"
    );
    assert_eq!(current.train_position, 0);
}

#[test]
fn federation_sync_rejects_git_option_injection_before_dp() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "r");
    let before = srv.dp.calls.lock().unwrap().clone();
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/r/federation/sync",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "peer_git_url": "--upload-pack=sh -c 'touch /tmp/pwned'"
        })),
    );
    assert_eq!(code, 400, "malicious peer_git_url must be rejected: {body}");
    // Ext:: and fd:: helper transports must also fail closed.
    for peer in ["ext::sh -c id", "fd::0", "-c core.sshCommand=sh"] {
        let (code, body) = srv.call(
            "POST",
            "/api/v1/repos/o/r/federation/sync",
            Some("admin-secret"),
            Some(&serde_json::json!({"peer_git_url": peer})),
        );
        assert_eq!(code, 400, "peer {peer:?} must be rejected: {body}");
    }
    // Write role is now below the Maintainer gate for federation sync.
    let (code, _) = srv.call(
        "POST",
        "/api/v1/repos/o/r/federation/sync",
        Some("writer-secret"),
        Some(&serde_json::json!({"peer_git_url": "https://example.com/o/r.git"})),
    );
    assert_eq!(code, 403, "Write must not invoke federation sync");
    let after = srv.dp.calls.lock().unwrap().clone();
    assert_eq!(
        before, after,
        "invalid federation sync must be rejected before any DP/git invocation"
    );
}

#[test]
fn repo_create_git_remote_url_rejects_option_injection() {
    let srv = TestServer::start(AuthMode::Strict {});
    for bad in [
        "--upload-pack=sh -c 'touch /tmp/pwned'",
        "ext::sh -c id",
        "fd::3",
        "-c core.sshCommand=sh",
    ] {
        let (code, body) = srv.call(
            "POST",
            "/api/v1/repos",
            Some("writer-secret"),
            Some(&serde_json::json!({
                "owner": "o",
                "name": "badremote",
                "mode": "shadow_read_only",
                "upstream_url": bad,
            })),
        );
        assert_eq!(code, 400, "upstream_url {bad:?} must be rejected: {body}");
    }
    // PATCH repo update path shares the same validator.
    srv.create_repo("o", "patchurl");
    let (code, body) = srv.call(
        "PATCH",
        "/api/v1/repos/o/patchurl",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "mode": "shadow_read_only",
            "upstream_url": "--upload-pack=sh -c id"
        })),
    );
    assert_eq!(
        code, 400,
        "PATCH upstream_url injection must be rejected: {body}"
    );
}

#[test]
fn write_token_cannot_set_github_api_base_ssrf() {
    let srv = TestServer::start(AuthMode::Strict {});
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "owner": "o",
            "name": "ssrf-write",
            "mode": "shadow_read_only",
            "upstream_url": "https://github.com/o/ssrf-write.git",
            "github_repo": "o/ssrf-write",
            "github_api_base": "http://169.254.169.254"
        })),
    );
    assert_eq!(
        code, 403,
        "Write token must not set github_api_base: {body}"
    );
    assert!(
        srv.store.get_repo("o", "ssrf-write").is_err(),
        "rejected repo must not be persisted"
    );

    // Admin tokens remain allowed to configure mock/LAN API bases.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "owner": "o",
            "name": "ssrf-admin",
            "mode": "shadow_read_only",
            "upstream_url": "https://github.com/o/ssrf-admin.git",
            "github_repo": "o/ssrf-admin",
            "github_api_base": "http://127.0.0.1:9"
        })),
    );
    assert_eq!(code, 201, "Admin may configure github_api_base: {body}");
}

#[test]
fn csrf_blocks_basic_cross_origin_and_form_posts_but_allows_bearer_same_origin() {
    let srv = TestServer::start(AuthMode::Strict {});
    let basic = format!(
        "Basic {}",
        graft_core::wire::encode_base64(b"writer:writer-secret")
    );
    let bearer = "Bearer writer-secret";
    let repo_body = br#"{"owner":"o","name":"csrf-repo","mode":"primary"}"#;

    // Cross-origin Origin on a Basic-authenticated mutation -> 403.
    let (code, body) = srv.call_raw(
        "POST",
        "/api/v1/repos",
        &[
            ("Authorization", basic.as_str()),
            ("Content-Type", "application/json"),
            ("Origin", "http://evil.example"),
        ],
        repo_body,
    );
    assert_eq!(
        code, 403,
        "cross-origin Basic CSRF must be rejected: {body}"
    );

    // Sec-Fetch-Site: cross-site on a Basic mutation -> 403.
    let (code, body) = srv.call_raw(
        "POST",
        "/api/v1/repos",
        &[
            ("Authorization", basic.as_str()),
            ("Content-Type", "application/json"),
            ("Sec-Fetch-Site", "cross-site"),
        ],
        repo_body,
    );
    assert_eq!(code, 403, "cross-site Basic CSRF must be rejected: {body}");

    // Form-encoded/text/plain browser simple POST payloads are rejected.
    for ct in [
        "application/x-www-form-urlencoded",
        "text/plain",
        "multipart/form-data; boundary=x",
    ] {
        let (code, body) = srv.call_raw(
            "POST",
            "/api/v1/repos",
            &[
                ("Authorization", bearer),
                ("Content-Type", ct),
                ("Origin", "http://evil.example"),
            ],
            repo_body,
        );
        assert_eq!(code, 415, "form content-type {ct} must be rejected: {body}");
    }

    // Same-origin Basic call (e.g. SPA browser session) is allowed.
    let same_origin = format!("http://{}", srv.addr);
    let (code, body) = srv.call_raw(
        "POST",
        "/api/v1/repos",
        &[
            ("Authorization", basic.as_str()),
            ("Content-Type", "application/json"),
            ("Origin", same_origin.as_str()),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        repo_body,
    );
    assert_eq!(
        code, 201,
        "same-origin Basic mutation must be allowed: {body}"
    );

    // Bearer-token CLI/curl calls are not ambient credentials and stay allowed
    // even when an Origin header is present.
    let (code, body) = srv.call_raw(
        "POST",
        "/api/v1/repos",
        &[
            ("Authorization", bearer),
            ("Content-Type", "application/json"),
            ("Origin", "http://evil.example"),
        ],
        br#"{"owner":"o","name":"csrf-bearer","mode":"primary"}"#,
    );
    assert_eq!(code, 201, "Bearer CLI mutation must be allowed: {body}");
}

#[test]
fn webhook_creation_blocks_ssrf_targets_by_default() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "hooks");
    for url in [
        "http://127.0.0.1:9000/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:9000/hook",
        "http://10.0.0.5/hook",
        "http://localhost:9000/hook",
    ] {
        let (code, body) = srv.call(
            "POST",
            "/api/v1/repos/o/hooks/webhooks",
            Some("admin-secret"),
            Some(&serde_json::json!({"url": url, "events": ["change.opened"]})),
        );
        assert_eq!(
            code, 400,
            "webhook {url} must be blocked by default: {body}"
        );
    }
}

#[test]
fn land_change_pins_snapshot_head_against_concurrent_mutation() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "landpin", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();
    let mut c = graft_cp::controlplane::zero_change();
    c.title = "land pin".into();
    c.source_ref = "refs/heads/a".into();
    c.target_branch = "main".into();
    c.head_oid = "1".repeat(40);
    let saved = srv.store.upsert_change("o", "landpin", c).unwrap();

    let store_cb = srv.store.clone();
    let number = saved.number;
    *srv.dp.on_land.lock().unwrap() =
        Some(Arc::new(move |_req: &graft_core::wire::LandRequest| {
            if let Ok(mut cur) = store_cb.get_change("o", "landpin", number) {
                cur.head_oid = "2".repeat(40);
                let _ = store_cb.upsert_change("o", "landpin", cur);
            }
        }));
    let err = srv
        .cp
        .land_change("o", "landpin", saved.number, "actor")
        .expect_err("snapshot head changed during land must abort merge marking");
    assert!(matches!(err, graft_cp::CpError::Invalid(_)), "{err:?}");
    let after = srv.store.get_change("o", "landpin", saved.number).unwrap();
    assert_eq!(after.state, graft_core::model::ChangeStateKind::Open);
    assert_eq!(after.head_oid, "2".repeat(40));
    assert!(after.merged_commit_oid.is_empty());
}

#[test]
fn train_revalidates_prefix_and_pins_speculative_commit() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "trainpin", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();
    let mut c1 = graft_cp::controlplane::zero_change();
    c1.title = "one".into();
    c1.source_ref = "refs/heads/a".into();
    c1.target_branch = "main".into();
    c1.head_oid = "1".repeat(40);
    let s1 = srv.store.upsert_change("o", "trainpin", c1).unwrap();
    let mut c2 = graft_cp::controlplane::zero_change();
    c2.title = "two".into();
    c2.source_ref = "refs/heads/b".into();
    c2.target_branch = "main".into();
    c2.head_oid = "2".repeat(40);
    let s2 = srv.store.upsert_change("o", "trainpin", c2).unwrap();

    // Mutate slot 1's head while materializing slot 2; execute_train must
    // revalidate all prefix slots and abort the ref update.
    let store_cb = srv.store.clone();
    let num1 = s1.number;
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.r#ref == "refs/graft/train/main/2"
            && !req.new_oid.chars().all(|ch| ch == '0')
            && let Ok(mut cur) = store_cb.get_change("o", "trainpin", num1)
        {
            cur.head_oid = "f".repeat(40);
            let _ = store_cb.upsert_change("o", "trainpin", cur);
        }
    }));
    let report = srv.cp.execute_train("o", "trainpin", "tester").unwrap();
    assert!(
        report.landed_numbers.is_empty(),
        "stale prefix must abort landing: {report:?}"
    );
    assert!(
        srv.dp
            .update_ref_requests
            .lock()
            .unwrap()
            .iter()
            .all(|r| r.r#ref != "refs/heads/main"),
        "stale prefix must never advance main"
    );
    let after1 = srv.store.get_change("o", "trainpin", s1.number).unwrap();
    assert_eq!(after1.state, graft_core::model::ChangeStateKind::Open);
    assert_eq!(after1.head_oid, "f".repeat(40));
    let after2 = srv.store.get_change("o", "trainpin", s2.number).unwrap();
    assert_eq!(after2.state, graft_core::model::ChangeStateKind::Open);

    // Reset hook: mutate speculative_commit_oid/head while landing ref update;
    // the final update_change_if guard must refuse to mark Merged.
    *srv.dp.on_update_ref.lock().unwrap() = None;
    let store_cb2 = srv.store.clone();
    let num2 = s2.number;
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.r#ref == "refs/heads/main"
            && let Ok(mut cur) = store_cb2.get_change("o", "trainpin", num2)
        {
            cur.speculative_commit_oid = "e".repeat(40);
            let _ = store_cb2.upsert_change("o", "trainpin", cur);
        }
    }));
    // Re-run a fresh train pass (change 1 now has head f).
    let _ = srv.cp.execute_train("o", "trainpin", "tester").unwrap();
    let after2 = srv.store.get_change("o", "trainpin", s2.number).unwrap();
    assert_ne!(
        after2.state,
        graft_core::model::ChangeStateKind::Merged,
        "guard must not mark a change whose speculative commit changed"
    );
}

#[test]
fn hidden_refs_rejected_for_source_target_and_status() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "hidden", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    cfg.hide_ref_prefixes = vec!["refs/heads/artifacts/".into()];
    srv.cp.create_repo(cfg).unwrap();

    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/hidden/changes",
        None,
        Some(&serde_json::json!({
            "title": "hidden src",
            "source_ref": "refs/heads/artifacts/secret"
        })),
    );
    assert_eq!(code, 400, "hidden source_ref must reject: {body}");

    let (code, created) = srv.call(
        "POST",
        "/api/v1/repos/o/hidden/changes",
        None,
        Some(&serde_json::json!({
            "title": "valid",
            "source_ref": "refs/heads/feat",
            "head_oid": "1".repeat(40)
        })),
    );
    assert_eq!(code, 201, "{created}");
    let number = created["number"].as_i64().unwrap();
    let (code, body) = srv.call(
        "PATCH",
        &format!("/api/v1/repos/o/hidden/changes/{number}"),
        None,
        Some(&serde_json::json!({"target_branch": "artifacts/secret"})),
    );
    assert_eq!(code, 400, "hidden target_branch must reject: {body}");

    let (code, body) = srv.call(
        "GET",
        "/api/v1/repos/o/hidden/commits/artifacts%2Fsecret/status",
        None,
        None,
    );
    assert_eq!(code, 404, "hidden status rev must be 404: {body}");
    let (code, body) = srv.call(
        "GET",
        "/api/v1/repos/o/hidden/commits/refs%2Fheads%2Fmain/status",
        None,
        None,
    );
    assert_eq!(code, 200, "visible status rev must work: {body}");
}

#[test]
fn hidden_head_revisions_blocked_http_and_public_head_allowed() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "headhide", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    cfg.hide_ref_prefixes = vec!["refs/heads/artifacts/".into()];
    srv.cp.create_repo(cfg).unwrap();
    *srv.dp.resolve_ref_oid_override.lock().unwrap() = Some("b".repeat(40));
    let git_dir = srv.dir.join("dp-repos/o/headhide/repo.git");
    std::fs::create_dir_all(&git_dir).unwrap();
    let head_file = git_dir.join("HEAD");
    std::fs::write(&head_file, "ref: refs/heads/artifacts/secret\n").unwrap();

    let mut paths = Vec::new();
    for enc in ["HEAD", "HEAD%5E", "HEAD~1", "HEAD%40%7B0%7D"] {
        paths.extend([
            format!("/api/v1/repos/o/headhide/commits/{enc}/status"),
            format!("/api/v1/repos/o/headhide/commits/{enc}/diff"),
            format!("/api/v1/repos/o/headhide/git/commits/{enc}"),
            format!("/api/v1/repos/o/headhide/git/trees/{enc}"),
            format!("/api/v1/repos/o/headhide/git/blobs/{enc}"),
            format!("/api/v1/repos/o/headhide/tree?ref={enc}"),
            format!("/api/v1/repos/o/headhide/blob?ref={enc}&path=a"),
            format!("/api/v1/repos/o/headhide/commits?ref={enc}"),
            format!("/api/v1/repos/o/headhide/compare/{enc}...main"),
        ]);
    }
    paths.push("/api/v1/repos/o/headhide/git/ref/HEAD".into());
    for path in paths {
        let (code, body) = srv.call("GET", &path, None, None);
        assert_eq!(
            code, 404,
            "hidden HEAD-derived rev must be blocked at {path}: {body}"
        );
    }

    // HEAD symref on a public branch is allowed again.
    std::fs::write(&head_file, "ref: refs/heads/main\n").unwrap();
    for path in [
        "/api/v1/repos/o/headhide/commits/HEAD/status",
        "/api/v1/repos/o/headhide/tree?ref=HEAD",
        "/api/v1/repos/o/headhide/blob?ref=HEAD&path=a",
        "/api/v1/repos/o/headhide/commits?ref=HEAD",
        "/api/v1/repos/o/headhide/git/commits/HEAD",
        "/api/v1/repos/o/headhide/git/trees/HEAD",
        "/api/v1/repos/o/headhide/compare/HEAD...main",
    ] {
        let (code, body) = srv.call("GET", path, None, None);
        assert_eq!(code, 200, "public HEAD must work at {path}: {body}");
    }

    // Without a HEAD file (or co-located repo) the default branch is used.
    let mut fallback = RepoConfig::new("o", "headfallback", None);
    fallback.mode = graft_core::model::RepoModeKind::Primary;
    fallback.default_branch = "artifacts/secret".into();
    fallback.hide_ref_prefixes = vec!["refs/heads/artifacts/".into()];
    srv.cp.create_repo(fallback).unwrap();
    let (code, body) = srv.call(
        "GET",
        "/api/v1/repos/o/headfallback/commits/HEAD/status",
        None,
        None,
    );
    assert_eq!(
        code, 404,
        "hidden default branch HEAD must fail closed: {body}"
    );
}

#[test]
fn token_creation_strictly_parses_repos_scope() {
    let srv = TestServer::start(AuthMode::Strict {});
    for (i, bad) in [
        serde_json::json!("o/r"),
        serde_json::json!([1]),
        serde_json::json!(["o/r", null]),
        serde_json::json!({"o": "r"}),
    ]
    .into_iter()
    .enumerate()
    {
        let (code, body) = srv.call(
            "POST",
            "/api/v1/auth/tokens",
            Some("admin-secret"),
            Some(&serde_json::json!({
                "login": format!("bad-{i}"),
                "role": "read",
                "repos": bad
            })),
        );
        assert_eq!(code, 400, "malformed repos scope must be 400: {body}");
    }
    for (i, repos) in [
        None,
        Some(serde_json::json!(null)),
        Some(serde_json::json!([])),
    ]
    .into_iter()
    .enumerate()
    {
        let mut body = serde_json::json!({"login": format!("ok-{i}"), "role": "read"});
        if let Some(r) = repos {
            body["repos"] = r;
        }
        let (code, resp) = srv.call(
            "POST",
            "/api/v1/auth/tokens",
            Some("admin-secret"),
            Some(&body),
        );
        assert_eq!(code, 201, "absent/null/empty repos accepted: {resp}");
    }
}

#[test]
fn streaming_artifact_upload_enforces_basic_csrf() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "artcsrf");
    let basic = format!(
        "Basic {}",
        graft_core::wire::encode_base64(b"writer:writer-secret")
    );
    let (code, body) = srv.call_raw(
        "POST",
        "/api/v1/repos/o/artcsrf/artifacts?filename=a.txt",
        &[
            ("Authorization", basic.as_str()),
            ("Content-Type", "application/json"),
            ("Origin", "http://evil.example"),
        ],
        b"data",
    );
    assert_eq!(
        code, 403,
        "cross-origin Basic artifact upload must be 403: {body}"
    );

    let same_origin = format!("http://{}", srv.addr);
    let (code, body) = srv.call_raw(
        "POST",
        "/api/v1/repos/o/artcsrf/artifacts?filename=a.txt",
        &[
            ("Authorization", basic.as_str()),
            ("Content-Type", "text/plain"),
            ("Origin", same_origin.as_str()),
            ("Sec-Fetch-Site", "same-origin"),
        ],
        b"data",
    );
    assert_eq!(
        code, 201,
        "same-origin Basic artifact upload must succeed: {body}"
    );
}

#[test]
fn privileged_repo_create_fields_require_maintainer_and_local_upstreams_are_blocked() {
    let srv = TestServer::start(AuthMode::Strict {});

    // Plain primary repo remains creatable by a Write token.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos",
        Some("writer-secret"),
        Some(&serde_json::json!({"owner": "o", "name": "plain-write", "mode": "primary"})),
    );
    assert_eq!(code, 201, "Write may create a plain repo: {body}");

    // Any privileged upstream/mode/security field requires Maintainer+.
    for (name, extra) in [
        (
            "priv-upstream",
            serde_json::json!({"mode": "shadow_read_only", "upstream_url": "https://github.com/o/r.git"}),
        ),
        (
            "priv-mirror",
            serde_json::json!({"mirror_url": "https://example.com/m.git"}),
        ),
        ("priv-mode", serde_json::json!({"mode": "shadow_read_only"})),
        (
            "priv-protected",
            serde_json::json!({"protected_paths": ["docs/"]}),
        ),
        (
            "priv-exclude",
            serde_json::json!({"scan_exclude_globs": ["vendor/**"]}),
        ),
        (
            "priv-rules",
            serde_json::json!({"custom_rules": [{"id": "r", "pattern": "SECRET[0-9]+"}]}),
        ),
        (
            "priv-hide",
            serde_json::json!({"hide_ref_prefixes": ["refs/heads/secret/"]}),
        ),
        ("priv-github", serde_json::json!({"github_repo": "o/r"})),
        (
            "priv-node",
            serde_json::json!({"data_plane_node_id": "dp-node-1"}),
        ),
        (
            "priv-retention",
            serde_json::json!({"closed_change_retention_seconds": 1}),
        ),
    ] {
        let mut body = serde_json::json!({"owner": "o", "name": name});
        for (k, v) in extra.as_object().unwrap() {
            body[k] = v.clone();
        }
        let (code, resp) = srv.call("POST", "/api/v1/repos", Some("writer-secret"), Some(&body));
        assert_eq!(
            code, 403,
            "Write must not set {name} privileged fields: {resp}"
        );
        assert!(
            srv.store.get_repo("o", name).is_err(),
            "rejected repo {name} must not be persisted"
        );
    }

    // Admin create with local/file/ssh/git upstream transports is rejected by default.
    for (idx, bad) in [
        "file:///tmp/upstream.git",
        "/tmp/upstream.git",
        "./upstream.git",
        "ssh://git@example.com/o/r.git",
        "git://example.com/o/r.git",
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("local-up-{idx}");
        let (code, resp) = srv.call(
            "POST",
            "/api/v1/repos",
            Some("admin-secret"),
            Some(&serde_json::json!({
                "owner": "o",
                "name": name,
                "mode": "shadow_read_only",
                "upstream_url": bad,
            })),
        );
        assert_eq!(code, 400, "must reject upstream_url {bad:?}: {resp}");
        assert!(srv.store.get_repo("o", &name).is_err());
    }
    let (code, resp) = srv.call(
        "PATCH",
        "/api/v1/repos/o/plain-write",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "mode": "shadow_read_only",
            "upstream_url": "file:///tmp/upstream.git",
        })),
    );
    assert_eq!(code, 400, "PATCH must reject local upstream_url: {resp}");
}

#[test]
fn create_repo_rolls_back_cp_state_when_dp_ensure_repo_fails() {
    let srv = TestServer::start(AuthMode::Strict {});
    *srv.dp.fail_ensure_repo.lock().unwrap() = true;
    let err = srv
        .cp
        .create_repo(RepoConfig::new("o", "rollback", None))
        .expect_err("ensure_repo failure must fail create_repo");
    assert!(
        err.to_string().contains("ensure_repo"),
        "unexpected error: {err}"
    );
    assert!(
        srv.store.get_repo("o", "rollback").is_err(),
        "CP state must be rolled back after ensure_repo failure"
    );
    assert!(
        srv.dp
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "ensure_repo")
    );
    // Once the DP recovers, the same coordinate can be created cleanly.
    *srv.dp.fail_ensure_repo.lock().unwrap() = false;
    let saved = srv
        .cp
        .create_repo(RepoConfig::new("o", "rollback", None))
        .unwrap();
    assert_eq!(saved.full_name(), "o/rollback");
}

#[test]
fn create_repo_rollback_persistence_error_is_surfaced() {
    use graft_core::wire::EnsureRepoRequest;
    let srv = TestServer::start(AuthMode::DevOpen {});
    let dir = srv.dir.clone();
    *srv.dp.on_ensure_repo.lock().unwrap() = Some(Arc::new(move |_req: &EnsureRepoRequest| {
        let owner_dir = dir.join("cp-state").join("o");
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&owner_dir, std::fs::Permissions::from_mode(0o555));
        true
    }));
    let err = srv
        .cp
        .create_repo(RepoConfig::new("o", "createrberr", None))
        .expect_err("ensure_repo failure must fail create_repo");
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(
        srv.dir.join("cp-state").join("o"),
        std::fs::Permissions::from_mode(0o755),
    );
    assert!(
        err.to_string().contains("rollback failed"),
        "delete_repo rollback error must be surfaced: {err}"
    );
}

#[test]
fn attestation_and_check_run_writes_require_maintainer_and_record_creator() {
    let srv = TestServer::start(AuthMode::Strict {});
    let (code, repo) = srv.call(
        "POST",
        "/api/v1/repos",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "owner": "o",
            "name": "att2",
            "mode": "primary",
            "required_checks": ["unit"]
        })),
    );
    assert_eq!(code, 201, "create repo: {repo}");
    let head = "1".repeat(40);

    // Plain Write tokens can never write attestations/check-runs.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/att2/attestations",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "check_id": "unit",
            "head_oid": head,
            "verdict": "pass"
        })),
    );
    assert_eq!(
        code, 403,
        "Write POST /attestations must be forbidden: {body}"
    );

    let (code, body) = srv.call(
        "POST",
        &format!("/api/v1/repos/o/att2/commits/{head}/check-runs"),
        Some("writer-secret"),
        Some(&serde_json::json!({
            "check_id": "unit",
            "verdict": "pass",
            "base_also_failed": true
        })),
    );
    assert_eq!(
        code, 403,
        "Write POST /check-runs must be forbidden: {body}"
    );

    // Maintainer creates a check-run; creator identity is bound server-side.
    let (code, created) = srv.call(
        "POST",
        &format!("/api/v1/repos/o/att2/commits/{head}/check-runs"),
        Some("maint-secret"),
        Some(&serde_json::json!({
            "check_id": "unit",
            "verdict": "pass"
        })),
    );
    assert_eq!(code, 201, "maintainer check-run create: {created}");
    assert_eq!(created["created_by"], "maint");
    let id = created["id"].as_str().unwrap().to_string();

    // Plain Write cannot PATCH a check-run verdict either.
    let (code, body) = srv.call(
        "PATCH",
        &format!("/api/v1/repos/o/att2/check-runs/{id}"),
        Some("writer-secret"),
        Some(&serde_json::json!({"verdict": "fail"})),
    );
    assert_eq!(
        code, 403,
        "Write PATCH /check-runs must be forbidden: {body}"
    );

    let (code, updated) = srv.call(
        "PATCH",
        &format!("/api/v1/repos/o/att2/check-runs/{id}"),
        Some("maint-secret"),
        Some(&serde_json::json!({"verdict": "fail", "summary": "failed"})),
    );
    assert_eq!(code, 200, "maintainer PATCH: {updated}");
    assert_eq!(updated["verdict"], "fail");

    // Maintainer POST /attestations also records the creator principal.
    let (code, att) = srv.call(
        "POST",
        "/api/v1/repos/o/att2/attestations",
        Some("maint-secret"),
        Some(&serde_json::json!({
            "check_id": "unit",
            "head_oid": head,
            "base_oid": head,
            "verdict": "pass"
        })),
    );
    assert_eq!(code, 201, "maintainer attestation: {att}");
    assert_eq!(att["created_by"], "maint");

    // Attestation writes to a bogus repo fail fast before storing state.
    let (code, _) = srv.call(
        "POST",
        "/api/v1/repos/no/such/attestations",
        Some("maint-secret"),
        Some(&serde_json::json!({
            "check_id": "unit",
            "head_oid": head,
            "verdict": "pass"
        })),
    );
    assert_eq!(code, 404);
}

#[test]
fn spawn_ingest_requires_maintainer_binds_actor_and_validates_sha_and_epoch() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "spawn");
    let bytes = b"bundle-bytes";
    let sha: String = Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let b64 = base64::engine::general_purpose::STANDARD.encode(bytes);
    let mut body = serde_json::json!({
        "owner": "o",
        "name": "spawn",
        "task_id": "t1",
        "base_oid": "b".repeat(40),
        "head_oid": "h".repeat(40),
        "bundle_sha256": sha,
        "bundle_base64": b64,
        "authority": {"node_id": "node", "boot_id": "boot", "lease_epoch": 1},
        "actor": "spoofed-actor"
    });

    for path in [
        "/api/v1/spawn/repos/o/spawn/ingest-bundle",
        "/api/v1/repos/o/spawn/spawn/ingest-bundle",
    ] {
        let (code, resp) = srv.call("POST", path, Some("writer-secret"), Some(&body));
        assert_eq!(
            code, 403,
            "Write must not ingest bundles via {path}: {resp}"
        );
    }

    let mut bad_sha = body.clone();
    bad_sha["bundle_sha256"] = serde_json::json!("not-a-sha");
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/spawn/repos/o/spawn/ingest-bundle",
        Some("maint-secret"),
        Some(&bad_sha),
    );
    assert_eq!(
        code, 400,
        "malformed bundle_sha256 must be rejected: {resp}"
    );

    let mut max_epoch = body.clone();
    max_epoch["authority"]["lease_epoch"] = serde_json::json!(u64::MAX);
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/spawn/repos/o/spawn/ingest-bundle",
        Some("maint-secret"),
        Some(&max_epoch),
    );
    assert_eq!(code, 400, "u64::MAX lease_epoch must be rejected: {resp}");
    assert!(
        !srv.dp
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "ingest_bundle"),
        "invalid spawn ingest requests must not reach the DP"
    );

    let (code, ingested) = srv.call(
        "POST",
        "/api/v1/spawn/repos/o/spawn/ingest-bundle",
        Some("maint-secret"),
        Some(&body),
    );
    assert_eq!(code, 201, "maintainer spawn ingest: {ingested}");
    assert_eq!(
        ingested["change"]["author"]["login"], "maint",
        "actor must bind to authenticated principal, not body actor: {ingested}"
    );
    assert_ne!(ingested["change"]["author"]["login"], "spoofed-actor");

    // A failed DP ingest must not poison the persisted fencing floor.
    body["task_id"] = serde_json::json!("t2");
    *srv.dp.fail_ingest_bundle.lock().unwrap() = Some("dp verify failed".into());
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/spawn/repos/o/spawn/ingest-bundle",
        Some("maint-secret"),
        Some(&body),
    );
    assert_eq!(code, 400, "DP failure must surface: {resp}");
    assert_eq!(
        srv.store.spawn_fencing_floor("o", "spawn", "t2").unwrap(),
        0,
        "task epoch must not persist before DP success"
    );
    *srv.dp.fail_ingest_bundle.lock().unwrap() = None;
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/spawn/repos/o/spawn/ingest-bundle",
        Some("maint-secret"),
        Some(&body),
    );
    assert_eq!(code, 201, "retry after DP recovery: {resp}");
    assert_eq!(
        srv.store.spawn_fencing_floor("o", "spawn", "t2").unwrap(),
        1
    );
}

#[test]
fn change_mutations_enforce_author_or_maintainer_ownership() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "own");
    srv.cp
        .tokens
        .try_register_raw(
            "tok-writer2",
            "writer2-secret",
            "writer2",
            PrincipalKind::Human,
            Role::Write,
            Vec::new(),
        )
        .unwrap();

    let (code, created) = srv.call(
        "POST",
        "/api/v1/repos/o/own/changes",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "change_id": "owned-1",
            "title": "owner change",
            "source_ref": "refs/heads/feature",
            "head_oid": "1".repeat(40)
        })),
    );
    assert_eq!(code, 201, "create change: {created}");
    let num = created["number"].as_i64().unwrap();

    // Another Write principal cannot overwrite via source_ref, change_id, or PATCH.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/own/changes",
        Some("writer2-secret"),
        Some(&serde_json::json!({
            "title": "hijack",
            "source_ref": "refs/heads/feature",
            "head_oid": "2".repeat(40)
        })),
    );
    assert_eq!(code, 403, "cross-author POST overwrite must fail: {body}");

    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/own/changes",
        Some("writer2-secret"),
        Some(&serde_json::json!({
            "change_id": "owned-1",
            "title": "hijack id",
            "source_ref": "refs/heads/other",
            "head_oid": "2".repeat(40)
        })),
    );
    assert_eq!(
        code, 403,
        "cross-author change_id collision must fail: {body}"
    );

    let (code, body) = srv.call(
        "PATCH",
        &format!("/api/v1/repos/o/own/changes/{num}"),
        Some("writer2-secret"),
        Some(&serde_json::json!({"state": "closed"})),
    );
    assert_eq!(code, 403, "cross-author PATCH close must fail: {body}");

    // proc-receive Change-Id collision follows the same ownership rule.
    let proc_req = HookRequest {
        kind: "proc-receive".into(),
        repo: "o/own".into(),
        actor: "writer2".into(),
        updates: vec![HookRefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "3".repeat(40),
            ref_name: "refs/for/main".into(),
        }],
        push_options: vec!["change-id=owned-1".into()],
        git_env: Vec::new(),
        principal: Some(Principal {
            kind: PrincipalKind::Human,
            login: "writer2".into(),
            agent_id: String::new(),
            machine_id: String::new(),
            session_id: String::new(),
            role: Some(Role::Write),
        }),
    };
    let resp = srv.cp.handle_hook(proc_req).unwrap();
    assert_eq!(resp.results.len(), 1);
    assert!(
        !resp.results[0].ok,
        "cross-author Change-Id collision must be rejected: {resp:?}"
    );

    let current = srv.store.get_change("o", "own", num).unwrap();
    assert_eq!(current.title, "owner change");
    assert_eq!(current.state, graft_core::model::ChangeStateKind::Open);
    assert_eq!(current.head_oid, "1".repeat(40));
    assert_eq!(current.author.login, "writer");

    // Maintainer/Admin may close another principal's change.
    let (code, closed) = srv.call(
        "PATCH",
        &format!("/api/v1/repos/o/own/changes/{num}"),
        Some("maint-secret"),
        Some(&serde_json::json!({"state": "closed"})),
    );
    assert_eq!(code, 200, "maintainer close: {closed}");
    assert_eq!(closed["state"], "closed");
    assert_eq!(closed["author"]["login"], "writer");
}

#[test]
fn hook_diff_errors_fail_closed_in_pre_and_proc_receive() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "diff");
    *srv.dp.fail_diff.lock().unwrap() = Some("git diff exploded".into());
    let principal = Principal {
        kind: PrincipalKind::Human,
        login: "writer".into(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: Some(Role::Write),
    };
    let pre = HookRequest {
        kind: "pre-receive".into(),
        repo: "o/diff".into(),
        actor: "writer".into(),
        updates: vec![HookRefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "1".repeat(40),
            ref_name: "refs/heads/feature".into(),
        }],
        push_options: Vec::new(),
        git_env: Vec::new(),
        principal: Some(principal.clone()),
    };
    let resp = srv.cp.handle_hook(pre).unwrap();
    assert!(!resp.allowed, "pre-receive diff error must fail closed");
    assert!(
        resp.messages.iter().any(|m| m.contains("fail-closed")),
        "message must explain fail-closed diff error: {:?}",
        resp.messages
    );

    let proc_req = HookRequest {
        kind: "proc-receive".into(),
        repo: "o/diff".into(),
        actor: "writer".into(),
        updates: vec![HookRefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "2".repeat(40),
            ref_name: "refs/for/main".into(),
        }],
        push_options: Vec::new(),
        git_env: Vec::new(),
        principal: Some(principal),
    };
    let resp = srv.cp.handle_hook(proc_req).unwrap();
    assert_eq!(resp.results.len(), 1);
    assert!(
        !resp.results[0].ok,
        "proc-receive diff error must fail closed"
    );
    assert!(
        resp.results[0].reason.contains("fail-closed"),
        "reason must explain fail-closed diff error: {:?}",
        resp.results[0].reason
    );
}

#[test]
fn federation_sync_enforces_http_only_peer_transport_policy_before_dp() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "fedurl");
    let before = srv.dp.calls.lock().unwrap().clone();
    for peer in [
        "file:///tmp/peer.git",
        "/tmp/peer.git",
        "git://example.com/o/r.git",
        "ssh://git@example.com/o/r.git",
    ] {
        let (code, body) = srv.call(
            "POST",
            "/api/v1/repos/o/fedurl/federation/sync",
            Some("admin-secret"),
            Some(&serde_json::json!({"peer_git_url": peer})),
        );
        assert_eq!(
            code, 400,
            "non-HTTP(S) peer_git_url {peer:?} must be rejected: {body}"
        );
    }
    let after = srv.dp.calls.lock().unwrap().clone();
    assert_eq!(
        before, after,
        "rejected federation sync must not invoke DP/git"
    );
}

#[test]
fn dev_open_with_tokens_enforces_rbac_on_admin_nodes_and_org_bulk() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    let (code, _) = srv.call("GET", "/api/v1/admin/nodes", None, None);
    assert_eq!(
        code, 401,
        "anonymous must not list admin nodes when tokens exist"
    );
    let (code, _) = srv.call("GET", "/api/v1/admin/nodes", Some("writer-secret"), None);
    assert_eq!(code, 403, "Write token must not list admin nodes");
    let (code, nodes) = srv.call("GET", "/api/v1/admin/nodes", Some("admin-secret"), None);
    assert_eq!(code, 200, "admin node list: {nodes}");
    assert!(nodes.is_array());

    let bulk = serde_json::json!({"repos": [{"name": "one", "mode": "primary"}]});
    let (code, body) = srv.call("POST", "/api/v1/orgs/acme/repos/bulk", None, Some(&bulk));
    assert_eq!(code, 401, "anonymous bulk onboarding must be 401: {body}");
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("writer-secret"),
        Some(&bulk),
    );
    assert_eq!(code, 403, "Write bulk onboarding must be 403: {body}");
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("maint-secret"),
        Some(&bulk),
    );
    assert_eq!(code, 200, "maintainer bulk onboarding: {body}");
    assert_eq!(body["created"].as_array().unwrap().len(), 1);

    // Privileged fields still require Maintainer+ (Writer never reaches here).
    let priv_bulk = serde_json::json!({
        "repos": [{
            "name": "shadow",
            "mode": "shadow_read_only",
            "upstream_url": "https://github.com/acme/shadow.git"
        }]
    });
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("writer-secret"),
        Some(&priv_bulk),
    );
    assert_eq!(
        code, 403,
        "privileged bulk fields require maintainer: {body}"
    );
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("maint-secret"),
        Some(&priv_bulk),
    );
    assert_eq!(code, 200, "maintainer privileged bulk onboarding: {body}");
}

#[test]
fn shadow_sync_github_repo_override_requires_maintainer_and_valid_slug() {
    let srv = TestServer::start(AuthMode::Strict {});
    // Non-GitHub shadow mirror with an admin-configured GitHub slug.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "owner": "o",
            "name": "mirror",
            "mode": "shadow_read_only",
            "upstream_url": "https://gitlab.com/o/mirror.git",
            "github_repo": "acme/mirror"
        })),
    );
    assert_eq!(code, 201, "create mirror: {body}");

    // Write token cannot point server GitHub credentials at another repo.
    let calls_before = srv.dp.calls.lock().unwrap().len();
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/mirror/shadow/sync",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "github_repo": "victim/private",
            "skip_github_api": true
        })),
    );
    assert_eq!(
        code, 403,
        "Write must not override github_repo on shadow sync: {body}"
    );
    assert_eq!(
        srv.dp.calls.lock().unwrap().len(),
        calls_before,
        "rejected shadow sync must not invoke the Data Plane"
    );

    // Strict slug validation rejects malformed/injected coordinates.
    for bad in [
        "victim",
        "victim/",
        "/private",
        "victim//private",
        "../victim",
        "owner/..",
        "owner/a b",
        "owner/priv\u{0}ate",
        "owner/repo/extra",
        "owner/re po",
    ] {
        let (code, body) = srv.call(
            "POST",
            "/api/v1/repos/o/mirror/shadow/sync",
            Some("admin-secret"),
            Some(&serde_json::json!({
                "github_repo": bad,
                "skip_github_api": true
            })),
        );
        assert_eq!(
            code, 400,
            "invalid github_repo {bad:?} must be rejected: {body}"
        );
    }
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/mirror/shadow/sync",
        Some("admin-secret"),
        Some(&serde_json::json!({"github_repo": 42})),
    );
    assert_eq!(code, 400, "non-string github_repo must be rejected: {body}");

    // Same-value Write path (train_proof_writethrough_e2e) remains allowed.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/mirror/shadow/sync",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "github_repo": "acme/mirror",
            "skip_github_api": true
        })),
    );
    assert_eq!(
        code, 200,
        "same-value github_repo must stay writable by Write: {body}"
    );

    // Maintainer/Admin may override with a valid slug.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/repos/o/mirror/shadow/sync",
        Some("maint-secret"),
        Some(&serde_json::json!({
            "github_repo": "victim/private",
            "skip_github_api": true
        })),
    );
    assert_eq!(code, 200, "maintainer valid override: {body}");
}

#[test]
fn dev_open_with_tokens_enforces_rbac_on_privileged_repo_patch_and_bulk_node() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    srv.create_repo("o", "patchrbac");
    let (code, body) = srv.call(
        "POST",
        "/api/v1/admin/nodes",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "id": "dp-a",
            "url": "http://127.0.0.1:9000",
            "status": "active"
        })),
    );
    assert_eq!(code, 201, "register node: {body}");

    for (label, patch) in [
        ("mode", serde_json::json!({"mode": "shadow_read_only"})),
        (
            "upstream_url",
            serde_json::json!({"upstream_url": "https://github.com/o/r.git"}),
        ),
        (
            "bundle_uri",
            serde_json::json!({"bundle_uri": "file:///tmp/x.bundle"}),
        ),
        (
            "github_repo",
            serde_json::json!({"github_repo": "victim/private"}),
        ),
        (
            "data_plane_node_id",
            serde_json::json!({"data_plane_node_id": "dp-a"}),
        ),
        (
            "default_branch",
            serde_json::json!({"default_branch": "develop"}),
        ),
        (
            "closed_change_retention_seconds",
            serde_json::json!({"closed_change_retention_seconds": 3600}),
        ),
    ] {
        let (code, body) = srv.call(
            "PATCH",
            "/api/v1/repos/o/patchrbac",
            Some("writer-secret"),
            Some(&patch),
        );
        assert_eq!(
            code, 403,
            "Write token must not PATCH privileged field {label}: {body}"
        );
        let cfg = srv.store.get_repo("o", "patchrbac").unwrap();
        assert_eq!(
            cfg.github_repo, "",
            "rejected PATCH must not mutate {label}"
        );
    }

    let (code, body) = srv.call(
        "PATCH",
        "/api/v1/repos/o/patchrbac",
        None,
        Some(&serde_json::json!({"mode": "shadow_read_only"})),
    );
    assert_eq!(
        code, 401,
        "anonymous privileged PATCH must require auth when tokens exist: {body}"
    );

    // Write may not PATCH default_branch either: it is a privileged security
    // gate (changes which branch train/land/shadow treat as the base).
    let (code, body) = srv.call(
        "PATCH",
        "/api/v1/repos/o/patchrbac",
        Some("writer-secret"),
        Some(&serde_json::json!({"default_branch": "develop"})),
    );
    assert_eq!(
        code, 403,
        "Write token must not PATCH default_branch: {body}"
    );

    // Maintainer can change privileged fields, including github_repo/node pin,
    // default_branch, and closed-change retention.
    let (code, body) = srv.call(
        "PATCH",
        "/api/v1/repos/o/patchrbac",
        Some("maint-secret"),
        Some(&serde_json::json!({
            "github_repo": "o/r",
            "data_plane_node_id": "dp-a",
            "default_branch": "develop",
            "closed_change_retention_seconds": 3600
        })),
    );
    assert_eq!(code, 200, "maintainer privileged PATCH: {body}");
    assert_eq!(body["github_repo"], "o/r");
    assert_eq!(body["data_plane_node_id"], "dp-a");
    assert_eq!(body["default_branch"], "develop");
    assert_eq!(body["closed_change_retention_seconds"], 3600);

    // Bulk onboarding pinning data_plane_node_id requires Maintainer+ too.
    let bulk = serde_json::json!({
        "repos": [{"name": "bulknode", "data_plane_node_id": "dp-a"}]
    });
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("writer-secret"),
        Some(&bulk),
    );
    assert_eq!(
        code, 403,
        "Write bulk onboarding with data_plane_node_id must be 403: {body}"
    );
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("maint-secret"),
        Some(&bulk),
    );
    assert_eq!(code, 200, "maintainer bulk node pin: {body}");
    assert_eq!(body["created"][0]["data_plane_node_id"], "dp-a");
}

#[test]
fn update_repo_rolls_back_cp_state_when_dp_ensure_repo_fails() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "updrollback");
    let before = srv.store.get_repo("o", "updrollback").unwrap();
    assert_eq!(before.default_branch, "main");

    *srv.dp.fail_ensure_repo.lock().unwrap() = true;
    let (code, body) = srv.call(
        "PATCH",
        "/api/v1/repos/o/updrollback",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "default_branch": "develop",
            "bundle_uri": "file:///tmp/rollback.bundle"
        })),
    );
    assert_ne!(code, 200, "ensure_repo failure must fail PATCH: {body}");
    let after = srv.store.get_repo("o", "updrollback").unwrap();
    assert_eq!(
        after, before,
        "CP repo config must roll back after ensure_repo failure"
    );

    // Direct library path rolls back the same way.
    let patch = graft_core::model::RepoPatch {
        default_branch: Some("release".to_string()),
        ..graft_core::model::RepoPatch::default()
    };
    let err = srv
        .cp
        .update_repo("o", "updrollback", &patch)
        .expect_err("ensure_repo failure must fail update_repo");
    assert!(
        err.to_string().contains("ensure_repo"),
        "unexpected error: {err}"
    );
    assert_eq!(srv.store.get_repo("o", "updrollback").unwrap(), before);

    // Recovery: after the DP comes back, the same patch applies and persists.
    *srv.dp.fail_ensure_repo.lock().unwrap() = false;
    let updated = srv.cp.update_repo("o", "updrollback", &patch).unwrap();
    assert_eq!(updated.default_branch, "release");
    assert_eq!(
        srv.store
            .get_repo("o", "updrollback")
            .unwrap()
            .default_branch,
        "release"
    );
}

#[test]
fn dev_open_with_tokens_enforces_rbac_across_privileged_routes_and_patch_fields() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    srv.cp
        .tokens
        .try_register_raw(
            "tok-read",
            "read-secret",
            "reader",
            PrincipalKind::Human,
            Role::Read,
            Vec::new(),
        )
        .unwrap();
    srv.create_repo("o", "rbac");
    let mut c = graft_cp::controlplane::zero_change();
    c.title = "rbac change".into();
    c.source_ref = "refs/heads/a".into();
    c.target_branch = "main".into();
    c.head_oid = "1".repeat(40);
    let saved = srv.store.upsert_change("o", "rbac", c).unwrap();
    let change_route = [
        ("DELETE", "/api/v1/repos/o/rbac".to_string(), None),
        (
            "POST",
            "/api/v1/repos/o/rbac/maintenance".to_string(),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            format!("/api/v1/repos/o/rbac/changes/{}/land", saved.number),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            "/api/v1/repos/o/rbac/train/execute".to_string(),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            "/api/v1/repos/o/rbac/webhooks".to_string(),
            Some(serde_json::json!({
                "url": "https://example.com/hook",
                "events": ["change.opened"]
            })),
        ),
        (
            "POST",
            "/api/v1/repos/o/rbac/federation/sync".to_string(),
            Some(serde_json::json!({"peer_git_url": "https://example.com/o/r.git"})),
        ),
        (
            "POST",
            "/api/v1/federation/repos/o/rbac/sync".to_string(),
            Some(serde_json::json!({"peer_git_url": "https://example.com/o/r.git"})),
        ),
        (
            "POST",
            "/api/v1/federation/repos/o/rbac/cobs".to_string(),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            "/api/v1/repos/o/rbac/federation/cobs".to_string(),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            "/api/v1/spawn/repos/o/rbac/attest".to_string(),
            Some(serde_json::json!({})),
        ),
        (
            "POST",
            "/api/v1/repos/o/rbac/spawn/attest".to_string(),
            Some(serde_json::json!({})),
        ),
    ];
    for (method, path, body) in &change_route {
        let (code, resp) = srv.call(method, path, None, body.as_ref());
        assert_eq!(
            code, 401,
            "anonymous {method} {path} must be 401 when tokens exist: {resp}"
        );
        for (tok, label) in [("read-secret", "Read"), ("writer-secret", "Write")] {
            let (code, resp) = srv.call(method, path, Some(tok), body.as_ref());
            assert_eq!(
                code, 403,
                "{label} token {method} {path} must be 403: {resp}"
            );
        }
    }

    let before = srv.store.get_repo("o", "rbac").unwrap();
    for (field, val) in [
        ("hide_ref_prefixes", serde_json::json!(["refs/heads/x/"])),
        ("hotspot_paths", serde_json::json!(["src/x"])),
        ("reject_ai_trailer", serde_json::json!(true)),
        ("lease_enforcement", serde_json::json!("enforce_on_push")),
        ("default_branch", serde_json::json!("develop")),
        ("closed_change_retention_seconds", serde_json::json!(3600)),
    ] {
        let patch = serde_json::json!({ field: val });
        let (code, resp) = srv.call("PATCH", "/api/v1/repos/o/rbac", None, Some(&patch));
        assert_eq!(
            code, 401,
            "anonymous privileged PATCH {field} must be 401: {resp}"
        );
        for (tok, label) in [("read-secret", "Read"), ("writer-secret", "Write")] {
            let (code, resp) = srv.call("PATCH", "/api/v1/repos/o/rbac", Some(tok), Some(&patch));
            assert_eq!(
                code, 403,
                "{label} token privileged PATCH {field} must be 403: {resp}"
            );
        }
    }
    // Read token cannot even perform a non-privileged PATCH (Write required).
    let (code, resp) = srv.call(
        "PATCH",
        "/api/v1/repos/o/rbac",
        Some("read-secret"),
        Some(&serde_json::json!({"default_branch": "develop"})),
    );
    assert_eq!(code, 403, "Read token PATCH must be 403: {resp}");
    let after = srv.store.get_repo("o", "rbac").unwrap();
    assert_eq!(after, before, "denied PATCHes must not mutate config");
}

#[test]
fn update_repo_serializes_against_concurrent_patch_and_shadow_sync() {
    use graft_core::model::RepoPatch;
    use graft_core::wire::EnsureRepoRequest;
    use graft_cp::{GitHubApiMode, ShadowSyncOptions};

    let srv = TestServer::start(AuthMode::DevOpen {});
    srv.cp
        .create_repo(RepoConfig::new("o", "race", None))
        .unwrap();
    let state = Arc::new((Mutex::new(false), Condvar::new()));
    let hook_state = state.clone();
    *srv.dp.on_ensure_repo.lock().unwrap() = Some(Arc::new(move |req: &EnsureRepoRequest| {
        if req.default_branch == "first" {
            let (lock, cvar) = &*hook_state;
            let mut entered = lock.lock().unwrap();
            *entered = true;
            cvar.notify_all();
            while *entered {
                entered = cvar.wait(entered).unwrap();
            }
            return true;
        }
        false
    }));
    let cp = srv.cp.clone();
    let patch_first = RepoPatch {
        default_branch: Some("first".to_string()),
        ..RepoPatch::default()
    };
    let patch_second = RepoPatch {
        default_branch: Some("second".to_string()),
        ..RepoPatch::default()
    };
    std::thread::scope(|scope| {
        let t_a = scope.spawn(move || cp.update_repo("o", "race", &patch_first));
        {
            let (lock, cvar) = &*state;
            let mut entered = lock.lock().unwrap();
            while !*entered {
                entered = cvar.wait(entered).unwrap();
            }
        }
        let cp_b = srv.cp.clone();
        let t_b = scope.spawn(move || cp_b.update_repo("o", "race", &patch_second));
        std::thread::sleep(Duration::from_millis(80));
        {
            let (lock, cvar) = &*state;
            let mut entered = lock.lock().unwrap();
            *entered = false;
            cvar.notify_all();
        }
        let ra = t_a.join().unwrap();
        assert!(ra.is_err(), "first update must fail: {ra:?}");
        let rb = t_b.join().unwrap().expect("second update must succeed");
        assert_eq!(rb.default_branch, "second");
    });
    let cfg = srv.store.get_repo("o", "race").unwrap();
    assert_eq!(
        cfg.default_branch, "second",
        "failed update rollback must not clobber concurrent successful PATCH"
    );

    // Serialize update_repo against shadow_sync on the same repo.
    *srv.dp.on_ensure_repo.lock().unwrap() = None;
    let mut cfg = RepoConfig::new(
        "o",
        "syncrace",
        Some("https://github.com/o/r.git".to_string()),
    );
    cfg.mode = graft_core::model::RepoModeKind::ShadowReadOnly;
    srv.cp.create_repo(cfg).unwrap();
    let state = Arc::new((Mutex::new(false), Condvar::new()));
    let hook_state = state.clone();
    *srv.dp.on_ensure_repo.lock().unwrap() = Some(Arc::new(move |req: &EnsureRepoRequest| {
        if req.default_branch == "blocked" {
            let (lock, cvar) = &*hook_state;
            let mut entered = lock.lock().unwrap();
            *entered = true;
            cvar.notify_all();
            while *entered {
                entered = cvar.wait(entered).unwrap();
            }
        }
        false
    }));
    let cp = srv.cp.clone();
    let patch_blocked = RepoPatch {
        default_branch: Some("blocked".to_string()),
        ..RepoPatch::default()
    };
    std::thread::scope(|scope| {
        let t_update = scope.spawn(move || cp.update_repo("o", "syncrace", &patch_blocked));
        {
            let (lock, cvar) = &*state;
            let mut entered = lock.lock().unwrap();
            while !*entered {
                entered = cvar.wait(entered).unwrap();
            }
        }
        let cp_sync = srv.cp.clone();
        let opts = ShadowSyncOptions {
            github_api: GitHubApiMode::Disabled,
            ..ShadowSyncOptions::default()
        };
        let t_sync = scope.spawn(move || cp_sync.shadow_sync("o", "syncrace", opts));
        std::thread::sleep(Duration::from_millis(80));
        let calls = srv.dp.calls.lock().unwrap().clone();
        assert!(
            !calls.iter().any(|c| c == "shadow_fetch"),
            "shadow_sync must wait for the in-flight update_repo lock"
        );
        {
            let (lock, cvar) = &*state;
            let mut entered = lock.lock().unwrap();
            *entered = false;
            cvar.notify_all();
        }
        t_update.join().unwrap().expect("update must succeed");
        let status = t_sync.join().unwrap().expect("shadow sync must succeed");
        assert_eq!(status.base_oid, "b".repeat(40));
    });
    assert!(
        srv.dp
            .calls
            .lock()
            .unwrap()
            .iter()
            .any(|c| c == "shadow_fetch")
    );
}

#[test]
fn update_repo_rollback_persistence_error_is_surfaced_and_shadow_restored() {
    use graft_core::model::RepoModeKind;
    use graft_core::model::RepoPatch;
    use graft_core::wire::EnsureRepoRequest;
    use graft_cp::{GitHubApiMode, ShadowSyncOptions};

    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new(
        "o",
        "shadowrb",
        Some("https://github.com/o/r.git".to_string()),
    );
    cfg.mode = RepoModeKind::ShadowReadOnly;
    srv.cp.create_repo(cfg).unwrap();
    let opts = ShadowSyncOptions {
        github_api: GitHubApiMode::Disabled,
        ..ShadowSyncOptions::default()
    };
    srv.cp.shadow_sync("o", "shadowrb", opts).unwrap();
    let before_shadow = srv.store.stored_shadow("o", "shadowrb").unwrap();
    assert!(before_shadow.is_some());
    *srv.dp.fail_ensure_repo.lock().unwrap() = true;
    let patch = RepoPatch {
        mode: Some(RepoModeKind::Primary),
        ..RepoPatch::default()
    };
    srv.cp
        .update_repo("o", "shadowrb", &patch)
        .expect_err("ensure_repo failure must fail update");
    assert_eq!(
        srv.store.get_repo("o", "shadowrb").unwrap().mode,
        RepoModeKind::ShadowReadOnly
    );
    assert_eq!(
        srv.store.stored_shadow("o", "shadowrb").unwrap(),
        before_shadow,
        "rollback must restore the previous shadow snapshot"
    );

    // Rollback persistence error must surface instead of being discarded.
    *srv.dp.fail_ensure_repo.lock().unwrap() = false;
    srv.cp
        .create_repo(RepoConfig::new("o", "rberr", None))
        .unwrap();
    let dir = srv.dir.clone();
    *srv.dp.on_ensure_repo.lock().unwrap() = Some(Arc::new(move |_req: &EnsureRepoRequest| {
        let owner_dir = dir.join("cp-state").join("o");
        let _ = std::fs::remove_dir_all(&owner_dir);
        let _ = std::fs::write(&owner_dir, b"blocker");
        true
    }));
    let err = srv
        .cp
        .update_repo(
            "o",
            "rberr",
            &RepoPatch {
                default_branch: Some("persist-fail".to_string()),
                ..RepoPatch::default()
            },
        )
        .expect_err("ensure_repo failure must fail update");
    assert!(
        err.to_string().contains("rollback failed"),
        "rollback persistence error must be surfaced: {err}"
    );
    // Normalizing mixed hash/whitespace issue-scope prefixes is idempotent:
    // "# 42", "# # 42" and " ## 42 " all reduce to "42".
    let srv2 = TestServer::start(AuthMode::DevOpen {});
    let mut cfg2 = RepoConfig::new("o", "normscope", None);
    cfg2.mode = graft_core::model::RepoModeKind::Primary;
    cfg2.lease_enforcement = graft_core::model::LeaseEnforcement::EnforceOnPush {};
    srv2.cp.create_repo(cfg2).unwrap();
    let alice = Principal {
        kind: PrincipalKind::Human,
        login: "alice".into(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: Some(Role::Write),
    };
    let bob = Principal {
        login: "bob".into(),
        ..alice.clone()
    };
    let lease2 = srv2
        .cp
        .store
        .claim_lease(
            "o",
            "normscope",
            graft_core::model::Lease {
                id: String::new(),
                scope_kind: graft_core::model::LeaseScopeKind::Issue,
                scope_value: " ## 42 ".into(),
                holder: alice,
                acquired_at: graft_core::model::Timestamp::default(),
                expires_at: graft_core::model::Timestamp::default(),
            },
            Duration::from_secs(3600),
        )
        .unwrap();
    assert_eq!(lease2.scope_value, "42");
    for claim in ["# 42", "# # 42", "## 42"] {
        let pre = HookRequest {
            kind: "pre-receive".into(),
            repo: "o/normscope".into(),
            actor: "bob".into(),
            updates: vec![HookRefUpdate {
                old_oid: "0".repeat(40),
                new_oid: "1".repeat(40),
                ref_name: "refs/heads/feature".into(),
            }],
            push_options: vec![format!("claim={claim}")],
            git_env: Vec::new(),
            principal: Some(bob.clone()),
        };
        let resp = srv2.cp.handle_hook(pre).unwrap();
        assert!(
            !resp.allowed,
            "claim {claim:?} must contend with normalized lease: {:?}",
            resp.messages
        );
    }
}

#[test]
fn bulk_repo_onboarding_prevalidates_nodes_and_rolls_back_created_repos() {
    use graft_core::wire::EnsureRepoRequest;

    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    let (code, body) = srv.call(
        "POST",
        "/api/v1/admin/nodes",
        Some("admin-secret"),
        Some(&serde_json::json!({
            "id": "drain-node",
            "url": "http://127.0.0.1:9991",
            "status": "draining"
        })),
    );
    assert_eq!(code, 201, "register draining node: {body}");

    // Pre-validation: a bad pinned node later in the batch must abort the
    // whole batch before any earlier repo is created.
    let batch = serde_json::json!({
        "repos": [
            {"name": "pre-one"},
            {"name": "pre-two", "data_plane_node_id": "drain-node"}
        ]
    });
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("maint-secret"),
        Some(&batch),
    );
    assert_ne!(
        code, 200,
        "draining node pin must fail bulk pre-validation: {body}"
    );
    assert!(
        srv.store.get_repo("acme", "pre-one").is_err(),
        "pre-validation failure must not create earlier batch repos"
    );

    // Mid-batch DP failure must roll back repos created earlier in the batch.
    *srv.dp.on_ensure_repo.lock().unwrap() = Some(Arc::new(move |req: &EnsureRepoRequest| {
        req.name == "bulk-two"
    }));
    let batch = serde_json::json!({
        "repos": [
            {"name": "bulk-one"},
            {"name": "bulk-two"},
            {"name": "bulk-three"}
        ]
    });
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("maint-secret"),
        Some(&batch),
    );
    assert_ne!(code, 200, "mid-batch failure must fail: {body}");
    assert!(
        srv.store.get_repo("acme", "bulk-one").is_err(),
        "earlier created repo must be rolled back"
    );
    assert!(srv.store.get_repo("acme", "bulk-two").is_err());
    assert!(srv.store.get_repo("acme", "bulk-three").is_err());
}

#[test]
fn enforce_on_push_lease_issue_scope_hash_prefix_contends() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "enforce", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    cfg.lease_enforcement = graft_core::model::LeaseEnforcement::EnforceOnPush {};
    srv.cp.create_repo(cfg).unwrap();
    let alice = Principal {
        kind: PrincipalKind::Human,
        login: "alice".into(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: Some(Role::Write),
    };
    let bob = Principal {
        login: "bob".into(),
        ..alice.clone()
    };
    let lease = srv
        .cp
        .store
        .claim_lease(
            "o",
            "enforce",
            graft_core::model::Lease {
                id: String::new(),
                scope_kind: graft_core::model::LeaseScopeKind::Issue,
                scope_value: "#42".into(),
                holder: alice.clone(),
                acquired_at: graft_core::model::Timestamp::default(),
                expires_at: graft_core::model::Timestamp::default(),
            },
            Duration::from_secs(3600),
        )
        .unwrap();
    assert_eq!(lease.scope_value, "42");
    for claim in ["42", "#42", "# 42", "# # 42", " ## 42 "] {
        let pre = HookRequest {
            kind: "pre-receive".into(),
            repo: "o/enforce".into(),
            actor: "bob".into(),
            updates: vec![HookRefUpdate {
                old_oid: "0".repeat(40),
                new_oid: "1".repeat(40),
                ref_name: "refs/heads/feature".into(),
            }],
            push_options: vec![format!("claim={claim}")],
            git_env: Vec::new(),
            principal: Some(bob.clone()),
        };
        let resp = srv.cp.handle_hook(pre).unwrap();
        assert!(
            !resp.allowed,
            "enforce_on_push must reject claim {claim:?} against #42 lease: {:?}",
            resp.messages
        );
        assert!(
            resp.messages
                .iter()
                .any(|m| m.contains("REJECT lease conflict") && m.contains("42")),
            "unexpected rejection message: {:?}",
            resp.messages
        );
    }
}

fn add_train_pass_attestations(cp: &ControlPlane, store: &Store, owner: &str, name: &str) {
    use graft_core::model::{Attestation, AttestationVerdictKind, Timestamp};
    let report = cp.materialize_train(owner, name).unwrap();
    let (base_oid, tp) = cp.live_policy(owner, name).unwrap();
    for entry in report.entries {
        if entry.status != graft_core::model::TrainEntryStatus::Clean || entry.position <= 0 {
            continue;
        }
        store
            .add_attestation(
                owner,
                name,
                Attestation {
                    id: String::new(),
                    check_id: "ci".to_string(),
                    base_oid: base_oid.clone(),
                    head_oid: entry.speculative_commit_oid.clone(),
                    policy_hash: tp.policy_hash.clone(),
                    verdict: AttestationVerdictKind::Pass,
                    base_also_failed: false,
                    duration_ms: 0,
                    summary: String::new(),
                    artifact_digest: String::new(),
                    created_by: "tester".to_string(),
                    recorded_at: Timestamp::default(),
                },
            )
            .unwrap();
    }
}

#[test]
fn train_guard_miss_after_update_ref_stops_merging_and_reverts_branch() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "trainrevert", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();
    let mut c1 = graft_cp::controlplane::zero_change();
    c1.title = "one".into();
    c1.source_ref = "refs/heads/a".into();
    c1.target_branch = "main".into();
    c1.head_oid = "1".repeat(40);
    let s1 = srv.store.upsert_change("o", "trainrevert", c1).unwrap();
    let mut c2 = graft_cp::controlplane::zero_change();
    c2.title = "two".into();
    c2.source_ref = "refs/heads/b".into();
    c2.target_branch = "main".into();
    c2.head_oid = "2".repeat(40);
    let s2 = srv.store.upsert_change("o", "trainrevert", c2).unwrap();

    let base_oid = "b".repeat(40);
    add_train_pass_attestations(&srv.cp, &srv.store, "o", "trainrevert");
    let store_cb = srv.store.clone();
    let num1 = s1.number;
    let base_for_hook = base_oid.clone();
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.r#ref == "refs/heads/main"
            && req.expected_old_oid == base_for_hook
            && !req.new_oid.chars().all(|ch| ch == '0')
            && let Ok(mut cur) = store_cb.get_change("o", "trainrevert", num1)
        {
            cur.head_oid = "f".repeat(40);
            let _ = store_cb.upsert_change("o", "trainrevert", cur);
        }
    }));
    let report = srv.cp.execute_train("o", "trainrevert", "tester").unwrap();
    assert!(
        report.landed_numbers.is_empty(),
        "guard miss must not report landed changes: {report:?}"
    );
    let after1 = srv.store.get_change("o", "trainrevert", s1.number).unwrap();
    assert_eq!(after1.state, graft_core::model::ChangeStateKind::Open);
    assert_eq!(after1.head_oid, "f".repeat(40));
    let after2 = srv.store.get_change("o", "trainrevert", s2.number).unwrap();
    assert_eq!(
        after2.state,
        graft_core::model::ChangeStateKind::Open,
        "subsequent slots must not be marked Merged after a guard miss"
    );
    let reqs = srv.dp.update_ref_requests.lock().unwrap().clone();
    let main_updates: Vec<&UpdateRefRequest> = reqs
        .iter()
        .filter(|r| r.r#ref == "refs/heads/main")
        .collect();
    assert_eq!(
        main_updates.len(),
        2,
        "expected advance + compensating revert"
    );
    let tip = main_updates[0].new_oid.clone();
    assert_eq!(main_updates[0].expected_old_oid, base_oid);
    assert_eq!(main_updates[1].expected_old_oid, tip);
    assert_eq!(main_updates[1].new_oid, base_oid);
}

#[test]
fn train_execution_serializes_with_concurrent_close_patch() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "trainlock", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();
    let mut c = graft_cp::controlplane::zero_change();
    c.title = "lock".into();
    c.source_ref = "refs/heads/a".into();
    c.target_branch = "main".into();
    c.head_oid = "1".repeat(40);
    let saved = srv.store.upsert_change("o", "trainlock", c).unwrap();
    add_train_pass_attestations(&srv.cp, &srv.store, "o", "trainlock");

    let state = Arc::new((Mutex::new(false), Condvar::new()));
    let hook_state = state.clone();
    let halted = Arc::new(Mutex::new(false));
    let halted_hook = halted.clone();
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.r#ref.starts_with("refs/graft/train/") && !req.new_oid.chars().all(|ch| ch == '0') {
            let mut done = halted_hook.lock().unwrap();
            if !*done {
                *done = true;
                let (lock, cvar) = &*hook_state;
                let mut entered = lock.lock().unwrap();
                *entered = true;
                cvar.notify_all();
                while *entered {
                    entered = cvar.wait(entered).unwrap();
                }
            }
        }
    }));
    let cp = srv.cp.clone();
    std::thread::scope(|scope| {
        let t_exec = scope.spawn(move || cp.execute_train("o", "trainlock", "tester"));
        {
            let (lock, cvar) = &*state;
            let mut entered = lock.lock().unwrap();
            while !*entered {
                entered = cvar.wait(entered).unwrap();
            }
        }
        let t_close = scope.spawn(|| {
            let close_body = serde_json::json!({"state": "closed"});
            srv.call(
                "PATCH",
                &format!("/api/v1/repos/o/trainlock/changes/{}", saved.number),
                None,
                Some(&close_body),
            )
        });
        std::thread::sleep(Duration::from_millis(80));
        let during = srv
            .store
            .get_change("o", "trainlock", saved.number)
            .unwrap();
        assert_eq!(
            during.state,
            graft_core::model::ChangeStateKind::Open,
            "concurrent close PATCH must block until train execution completes"
        );
        {
            let (lock, cvar) = &*state;
            let mut entered = lock.lock().unwrap();
            *entered = false;
            cvar.notify_all();
        }
        let report = t_exec.join().unwrap().unwrap();
        assert_eq!(report.landed_numbers, vec![saved.number]);
        let (code, body) = t_close.join().unwrap();
        assert_eq!(
            code, 409,
            "close PATCH runs after the change was merged, not during train landing: {body}"
        );
    });
    let after = srv
        .store
        .get_change("o", "trainlock", saved.number)
        .unwrap();
    assert_eq!(after.state, graft_core::model::ChangeStateKind::Merged);
}

fn raw_json_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&serde_json::Value>,
) -> (u16, serde_json::Value) {
    let bytes = body
        .map(|v| serde_json::to_vec(v).unwrap())
        .unwrap_or_default();
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
        bytes.len()
    );
    if let Some(tok) = token {
        head.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    head.push_str("\r\n");
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&bytes).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head_txt = String::from_utf8_lossy(&raw[..head_end]);
    let status = head_txt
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
    let value = serde_json::from_slice(&raw[body_start..]).unwrap_or(serde_json::Value::Null);
    (status, value)
}

#[test]
fn dev_open_git_authorize_enforces_tokens_scope_role_and_401s() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    srv.cp
        .create_repo(RepoConfig::new("o", "gitok", None))
        .unwrap();
    srv.cp
        .create_repo(RepoConfig::new("o", "gitother", None))
        .unwrap();
    srv.cp
        .tokens
        .try_register_raw(
            "tok-read",
            "read-secret",
            "reader",
            PrincipalKind::Human,
            Role::Read,
            vec!["o/gitok".to_string()],
        )
        .unwrap();
    let req = |service: &str, auth: &str, repo: &str| graft_core::wire::AuthorizeGitRequest {
        owner: "o".into(),
        name: repo.into(),
        service: service.into(),
        actor: "client".into(),
        view: "default".into(),
        authorization: auth.into(),
    };

    // Missing credentials and invalid credentials both 401 in DevOpen+tokens.
    let missing = srv
        .cp
        .authorize_git(req("git-upload-pack", "", "gitok"))
        .unwrap();
    assert!(!missing.allowed);
    assert_eq!(missing.auth_status, 401);
    let invalid = srv
        .cp
        .authorize_git(req("git-upload-pack", "Bearer not-a-token", "gitok"))
        .unwrap();
    assert!(!invalid.allowed);
    assert_eq!(invalid.auth_status, 401);

    // Valid token binds its real principal/role.
    let ok = srv
        .cp
        .authorize_git(req("git-upload-pack", "Bearer writer-secret", "gitok"))
        .unwrap();
    assert!(ok.allowed, "{ok:?}");
    assert_eq!(
        ok.principal.as_ref().map(|p| p.login.as_str()),
        Some("writer")
    );
    let scoped_ok = srv
        .cp
        .authorize_git(req("git-upload-pack", "Bearer read-secret", "gitok"))
        .unwrap();
    assert!(scoped_ok.allowed, "{scoped_ok:?}");

    // Out-of-scope token -> 403.
    let out_of_scope = srv
        .cp
        .authorize_git(req("git-upload-pack", "Bearer read-secret", "gitother"))
        .unwrap();
    assert!(!out_of_scope.allowed);
    assert_eq!(out_of_scope.auth_status, 403);
    // Insufficient role for receive-pack -> 403.
    let low_role = srv
        .cp
        .authorize_git(req("git-receive-pack", "Bearer read-secret", "gitok"))
        .unwrap();
    assert!(!low_role.allowed);
    assert_eq!(low_role.auth_status, 403);
    let push_ok = srv
        .cp
        .authorize_git(req("git-receive-pack", "Bearer writer-secret", "gitok"))
        .unwrap();
    assert!(push_ok.allowed, "{push_ok:?}");

    // DevOpen with zero active tokens keeps the bounded dev principal, while a
    // presented invalid header still fails with 401.
    let bare = TestServer::start(AuthMode::DevOpen {});
    bare.cp
        .create_repo(RepoConfig::new("o", "plain", None))
        .unwrap();
    let dev = bare
        .cp
        .authorize_git(req("git-receive-pack", "", "plain"))
        .unwrap();
    assert!(dev.allowed, "{dev:?}");
    let dev_principal = dev.principal.expect("dev principal");
    assert_eq!(dev_principal.login, "dev");
    assert_eq!(dev_principal.role, Some(Role::Write));
    let bad_header = bare
        .cp
        .authorize_git(req("git-upload-pack", "Bearer bogus", "plain"))
        .unwrap();
    assert!(!bad_header.allowed);
    assert_eq!(bad_header.auth_status, 401);
}

#[test]
fn dev_open_revoked_only_tokens_recover_and_internal_routes_fail_closed() {
    let tokens_srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    let _ = tokens_srv
        .cp
        .create_repo(RepoConfig::new("o", "revoked", None));
    let internal_body = serde_json::json!({
        "owner": "o",
        "name": "revoked",
        "service": "git-upload-pack",
        "actor": "a",
        "view": "default"
    });
    // DevOpen with active tokens: empty internal token must fail closed.
    let (code, _) = tokens_srv.call("POST", "/internal/cp/authorize", None, Some(&internal_body));
    assert_eq!(code, 403, "internal route must fail closed with tokens");
    // Strict mode also fails closed.
    let strict_srv = TestServer::start(AuthMode::Strict {});
    let (code, _) = strict_srv.call("POST", "/internal/cp/authorize", None, Some(&internal_body));
    assert_eq!(code, 403, "internal route must fail closed in strict mode");
    // DevOpen with zero tokens keeps the legacy internal bootstrap.
    let bare = TestServer::start(AuthMode::DevOpen {});
    let _ = bare.cp.create_repo(RepoConfig::new("o", "revoked", None));
    let (code, body) = bare.call("POST", "/internal/cp/authorize", None, Some(&internal_body));
    assert_eq!(code, 200, "bare dev-open internal route: {body}");
    assert_eq!(body["allowed"], true);

    // Revoke the last active token: DevOpen must recover (no self-lockout).
    assert!(tokens_srv.cp.has_any_token());
    for id in ["tok-writer", "tok-maint", "tok-admin"] {
        tokens_srv.cp.tokens.revoke(id).unwrap();
    }
    assert!(!tokens_srv.cp.has_any_token());
    let req = graft_core::wire::AuthorizeGitRequest {
        owner: "o".into(),
        name: "revoked".into(),
        service: "git-upload-pack".into(),
        actor: "a".into(),
        view: "default".into(),
        authorization: String::new(),
    };
    let allowed = tokens_srv.cp.authorize_git(req.clone()).unwrap();
    assert!(
        allowed.allowed,
        "revoked-only DevOpen must recover: {allowed:?}"
    );
    let mut bad = req;
    bad.authorization = "Bearer bogus".into();
    let denied = tokens_srv.cp.authorize_git(bad).unwrap();
    assert!(!denied.allowed);
    assert_eq!(denied.auth_status, 401);
    let (code, body) =
        tokens_srv.call("POST", "/internal/cp/authorize", None, Some(&internal_body));
    assert_eq!(code, 200, "revoked-only internal route: {body}");
    assert_eq!(body["allowed"], true);
    let (code, body) = tokens_srv.call("GET", "/api/v1/repos", None, None);
    assert_eq!(code, 200, "revoked-only anonymous API: {body}");
}

#[test]
fn streaming_artifact_enforces_dev_open_token_rbac_and_scope() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    srv.cp
        .create_repo(RepoConfig::new("o", "artauth", None))
        .unwrap();
    srv.cp
        .create_repo(RepoConfig::new("o", "artother", None))
        .unwrap();
    srv.cp
        .tokens
        .try_register_raw(
            "tok-read",
            "read-secret",
            "reader",
            PrincipalKind::Human,
            Role::Read,
            Vec::new(),
        )
        .unwrap();
    srv.cp
        .tokens
        .try_register_raw(
            "tok-scoped",
            "scoped-secret",
            "scoped",
            PrincipalKind::Human,
            Role::Write,
            vec!["o/artother".to_string()],
        )
        .unwrap();
    let path = "/api/v1/repos/o/artauth/artifacts?filename=a.txt";
    let upl = |auth: Option<&str>| {
        let mut headers = vec![("Content-Type", "application/octet-stream")];
        if let Some(a) = auth {
            headers.push(("Authorization", a));
        }
        srv.call_raw("POST", path, &headers, b"data")
    };
    let (code, body) = upl(None);
    assert_eq!(code, 401, "anonymous upload must be 401: {body}");
    let (code, body) = upl(Some("Bearer bogus"));
    assert_eq!(code, 401, "invalid token upload must be 401: {body}");
    let (code, body) = upl(Some("Bearer read-secret"));
    assert_eq!(code, 403, "read token upload must be 403: {body}");
    let (code, body) = upl(Some("Bearer scoped-secret"));
    assert_eq!(code, 403, "out-of-scope upload must be 403: {body}");
    let (code, body) = upl(Some("Bearer writer-secret"));
    assert_eq!(code, 201, "writer upload must succeed: {body}");
    let meta: serde_json::Value = serde_json::from_str(&body).unwrap();
    let digest = meta["digest"].as_str().unwrap();
    let get_path = format!("/api/v1/repos/o/artauth/artifacts/{digest}");
    let (code, _) = srv.call_raw("GET", &get_path, &[], b"");
    assert_eq!(code, 401, "anonymous download must be 401");
    let (code, body) = srv.call_raw(
        "GET",
        &get_path,
        &[("Authorization", "Bearer read-secret")],
        b"",
    );
    assert_eq!(code, 200, "read download must succeed: {body}");
    assert_eq!(body, "data");
}

#[test]
fn train_guard_miss_keeps_merged_when_branch_revert_fails() {
    use graft_core::model::ChangeStateKind;
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "trainstay", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();
    let mut c1 = graft_cp::controlplane::zero_change();
    c1.title = "one".into();
    c1.source_ref = "refs/heads/a".into();
    c1.target_branch = "main".into();
    c1.head_oid = "1".repeat(40);
    let s1 = srv.store.upsert_change("o", "trainstay", c1).unwrap();
    let mut c2 = graft_cp::controlplane::zero_change();
    c2.title = "two".into();
    c2.source_ref = "refs/heads/b".into();
    c2.target_branch = "main".into();
    c2.head_oid = "2".repeat(40);
    let s2 = srv.store.upsert_change("o", "trainstay", c2).unwrap();
    let base_oid = "b".repeat(40);
    add_train_pass_attestations(&srv.cp, &srv.store, "o", "trainstay");

    let store_cb = srv.store.clone();
    let num2 = s2.number;
    let dp_cb = srv.dp.clone();
    let base_for_hook = base_oid.clone();
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.r#ref == "refs/heads/main"
            && req.expected_old_oid == base_for_hook
            && !req.new_oid.chars().all(|ch| ch == '0')
        {
            *dp_cb.resolve_ref_oid_override.lock().unwrap() = Some(req.new_oid.clone());
            if let Ok(mut cur) = store_cb.get_change("o", "trainstay", num2) {
                cur.head_oid = "f".repeat(40);
                let _ = store_cb.upsert_change("o", "trainstay", cur);
            }
        }
    }));
    let base_for_fail = base_oid.clone();
    *srv.dp.fail_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        req.r#ref == "refs/heads/main"
            && req.new_oid == base_for_fail
            && req.expected_old_oid != base_for_fail
    }));
    let err = srv
        .cp
        .execute_train("o", "trainstay", "tester")
        .expect_err("failed compensating revert must surface an explicit error");
    assert!(
        err.to_string().contains("compensation failed"),
        "unexpected error: {err}"
    );
    let after1 = srv.store.get_change("o", "trainstay", s1.number).unwrap();
    assert_eq!(
        after1.state,
        ChangeStateKind::Merged,
        "branch not confirmed back at base: slot 1 must stay Merged"
    );
    let after2 = srv.store.get_change("o", "trainstay", s2.number).unwrap();
    assert_eq!(after2.state, ChangeStateKind::Open, "slot 2 guard missed");
    // Compensation-failure path still reconciles the landed tip: remaining
    // open changes get fresh mergeability against `tip` and the train
    // execution is accounted for before returning the error.
    assert_eq!(
        after2.mergeability.kind,
        graft_core::model::MergeabilityKind::Clean,
        "mergeability must be recomputed against the landed tip"
    );
    assert_eq!(after2.mergeability.base_oid, after2.base_oid);
    assert_ne!(after2.base_oid, base_oid);
    let metrics = srv.store.metrics_rows();
    assert_eq!(
        metrics[0].snapshot.counters.train_executes, 1,
        "compensation-failure train execution must still increment train_executes"
    );
}

#[test]
fn execute_train_aborts_when_default_base_unresolvable() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("o", "trainbase", None);
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();
    *srv.dp.resolve_ref_not_found.lock().unwrap() = true;
    let err = srv
        .cp
        .execute_train("o", "trainbase", "tester")
        .expect_err("unresolvable base must abort");
    assert!(
        err.to_string().contains("does not resolve"),
        "unexpected error: {err}"
    );
    assert!(
        srv.dp.update_ref_requests.lock().unwrap().is_empty(),
        "must not issue any CAS when base is unresolved"
    );
}

#[test]
fn materialize_train_serializes_under_mutation_lock() {
    let srv = TestServer::start(AuthMode::DevOpen {});
    srv.cp
        .create_repo(RepoConfig::new("o", "matseq", None))
        .unwrap();
    let mut c = graft_cp::controlplane::zero_change();
    c.title = "seq".into();
    c.source_ref = "refs/heads/feat".into();
    c.target_branch = "main".into();
    c.head_oid = "f".repeat(40);
    srv.store.upsert_change("o", "matseq", c).unwrap();

    let state = Arc::new((Mutex::new(false), Mutex::new(false), Condvar::new()));
    // (entered, release, cv)
    let hook_state = state.clone();
    *srv.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req: &UpdateRefRequest| {
        if req.new_oid.chars().all(|ch| ch == '0') {
            return;
        }
        let (entered, release, cv) = &*hook_state;
        let mut e = entered.lock().unwrap();
        if !*e {
            *e = true;
            cv.notify_all();
            drop(e);
            let mut rel = release.lock().unwrap();
            while !*rel {
                rel = cv.wait(rel).unwrap();
            }
        }
    }));
    let cp1 = srv.cp.clone();
    let cp2 = srv.cp.clone();
    std::thread::scope(|scope| {
        let t1 = scope.spawn(move || cp1.materialize_train("o", "matseq"));
        {
            let (entered, _release, cv) = &*state;
            let mut e = entered.lock().unwrap();
            while !*e {
                e = cv.wait(e).unwrap();
            }
        }
        let t2 = scope.spawn(move || cp2.materialize_train("o", "matseq"));
        std::thread::sleep(Duration::from_millis(80));
        let during = srv
            .dp
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.as_str() == "update_ref")
            .count();
        {
            let (_entered, release, cv) = &*state;
            *release.lock().unwrap() = true;
            cv.notify_all();
        }
        t1.join().unwrap().unwrap();
        t2.join().unwrap().unwrap();
        assert_eq!(
            during, 1,
            "second materialize_train must wait on the per-repo mutation lock"
        );
    });
    assert_eq!(srv.dp.update_ref_requests.lock().unwrap().len(), 2);
}

#[test]
fn reconcile_peer_attempt_serializes_with_shadow_sync_lock_order() {
    use graft_cp::{GitHubApiMode, ShadowSyncOptions};
    let srv = TestServer::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new(
        "o",
        "peerlock",
        Some("https://github.com/o/r.git".to_string()),
    );
    cfg.mode = graft_core::model::RepoModeKind::Primary;
    srv.cp.create_repo(cfg).unwrap();
    let state = Arc::new((Mutex::new(false), Mutex::new(false), Condvar::new()));
    let hook_state = state.clone();
    *srv.dp.on_probe_peer.lock().unwrap() = Some(Arc::new(move |_req| {
        let (entered, release, cv) = &*hook_state;
        let mut e = entered.lock().unwrap();
        if !*e {
            *e = true;
            cv.notify_all();
            drop(e);
            let mut rel = release.lock().unwrap();
            while !*rel {
                rel = cv.wait(rel).unwrap();
            }
        }
    }));
    let cp_r = srv.cp.clone();
    let cp_s = srv.cp.clone();
    std::thread::scope(|scope| {
        let t_reconcile = scope.spawn(move || cp_r.reconcile_peer("o", "peerlock"));
        {
            let (entered, _release, cv) = &*state;
            let mut e = entered.lock().unwrap();
            while !*e {
                e = cv.wait(e).unwrap();
            }
        }
        let t_sync = scope.spawn(move || {
            cp_s.shadow_sync(
                "o",
                "peerlock",
                ShadowSyncOptions {
                    github_api: GitHubApiMode::Disabled,
                    ..ShadowSyncOptions::default()
                },
            )
        });
        std::thread::sleep(Duration::from_millis(80));
        assert!(
            !srv.dp
                .calls
                .lock()
                .unwrap()
                .iter()
                .any(|c| c == "shadow_fetch"),
            "shadow_sync must wait for reconcile's mutation->shadow locks"
        );
        {
            let (_entered, release, cv) = &*state;
            *release.lock().unwrap() = true;
            cv.notify_all();
        }
        let reconcile_res = t_reconcile.join().unwrap();
        assert!(reconcile_res.is_ok(), "reconcile failed: {reconcile_res:?}");
        let sync_res = t_sync.join().unwrap();
        assert!(sync_res.is_ok(), "shadow_sync failed: {sync_res:?}");
    });
}

#[test]
fn bulk_rollback_preserves_concurrently_patched_repo() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    let addr = srv.addr;
    *srv.dp.on_ensure_repo.lock().unwrap() = Some(Arc::new(move |req| {
        if req.name == "bulk-b" {
            let handle = std::thread::spawn(move || {
                raw_json_call(
                    addr,
                    "PATCH",
                    "/api/v1/repos/acme/bulk-a",
                    Some("admin-secret"),
                    Some(&serde_json::json!({"default_branch": "patched"})),
                )
            });
            let (code, body) = handle.join().unwrap();
            assert_eq!(code, 200, "concurrent PATCH must succeed: {body}");
            return true;
        }
        false
    }));
    let (code, body) = srv.call(
        "POST",
        "/api/v1/orgs/acme/repos/bulk",
        Some("maint-secret"),
        Some(&serde_json::json!({
            "repos": [
                {"name": "bulk-a"},
                {"name": "bulk-b"},
                {"name": "bulk-c"}
            ]
        })),
    );
    assert_ne!(code, 200, "bulk onboarding must fail: {body}");
    let kept = srv
        .store
        .get_repo("acme", "bulk-a")
        .expect("concurrently patched repo must survive rollback");
    assert_eq!(kept.default_branch, "patched");
    assert!(srv.store.get_repo("acme", "bulk-b").is_err());
    assert!(srv.store.get_repo("acme", "bulk-c").is_err());
}

#[test]
fn create_repo_rollback_skips_concurrently_patched_config() {
    use graft_core::model::RepoPatch;
    let srv = TestServer::start(AuthMode::DevOpen {});
    let store_cb = srv.store.clone();
    *srv.dp.on_ensure_repo.lock().unwrap() = Some(Arc::new(move |req| {
        if req.name == "condcreate" {
            let _ = store_cb.update_repo(
                "o",
                "condcreate",
                &RepoPatch {
                    default_branch: Some("patched".to_string()),
                    ..RepoPatch::default()
                },
            );
            return true;
        }
        false
    }));
    let err = srv
        .cp
        .create_repo(RepoConfig::new("o", "condcreate", None))
        .expect_err("ensure_repo failure must fail create_repo");
    assert!(
        err.to_string().contains("rollback skipped"),
        "changed config must not be deleted: {err}"
    );
    let kept = srv
        .store
        .get_repo("o", "condcreate")
        .expect("concurrently patched repo must survive");
    assert_eq!(kept.default_branch, "patched");
}

#[test]
fn dev_open_with_tokens_anonymous_cannot_reach_maintainer_gated_handlers() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    srv.create_repo("o", "gates");

    let (code, resp) = srv.call(
        "POST",
        "/api/v1/spawn/repos/o/gates/ingest-bundle",
        None,
        Some(&serde_json::json!({})),
    );
    assert_eq!(
        code, 401,
        "anonymous DevOpen spawn ingest must be 401 when tokens exist: {resp}"
    );
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/spawn/repos/o/gates/ingest-bundle",
        Some("writer-secret"),
        Some(&serde_json::json!({})),
    );
    assert_eq!(code, 403, "Write token spawn ingest must be 403: {resp}");

    let (code, resp) = srv.call(
        "POST",
        "/api/v1/repos/o/gates/attestations",
        None,
        Some(&serde_json::json!({})),
    );
    assert_eq!(
        code, 401,
        "anonymous DevOpen attestation write must be 401 when tokens exist: {resp}"
    );
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/repos/o/gates/attestations",
        Some("writer-secret"),
        Some(&serde_json::json!({})),
    );
    assert_eq!(code, 403, "Write token attestation must be 403: {resp}");
}

#[test]
fn persona_and_post_receive_change_hijack_rejected() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "own");
    srv.cp
        .tokens
        .try_register_raw(
            "tok-writer2",
            "writer2-secret",
            "writer2",
            PrincipalKind::Human,
            Role::Write,
            Vec::new(),
        )
        .unwrap();

    let (code, created) = srv.call(
        "POST",
        "/api/v1/repos/o/own/changes",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "change_id": "owned-hijack",
            "title": "owner change",
            "source_ref": "refs/heads/feature",
            "head_oid": "1".repeat(40)
        })),
    );
    assert_eq!(code, 201, "create change: {created}");
    let num = created["number"].as_i64().unwrap();

    // Persona create-pull by another Write principal on the same branch must
    // not overwrite the existing owned change.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/persona/repos/o/own/pulls",
        Some("writer2-secret"),
        Some(&serde_json::json!({
            "title": "persona hijack",
            "head": "feature",
            "base": "main"
        })),
    );
    assert_eq!(
        code, 403,
        "cross-author persona pull hijack must fail: {body}"
    );

    let writer2 = Principal {
        kind: PrincipalKind::Human,
        login: "writer2".into(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: Some(Role::Write),
    };
    // Post-receive branch hijack (matched by active source_ref).
    let branch_req = HookRequest {
        kind: "post-receive".into(),
        repo: "o/own".into(),
        actor: "writer2".into(),
        updates: vec![HookRefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "4".repeat(40),
            ref_name: "refs/heads/feature".into(),
        }],
        push_options: Vec::new(),
        git_env: Vec::new(),
        principal: Some(writer2.clone()),
    };
    let resp = srv.cp.handle_hook(branch_req).unwrap();
    assert!(
        resp.messages
            .iter()
            .any(|m| m.contains("owned by another principal")),
        "post-receive branch hijack must be rejected: {resp:?}"
    );

    // Post-receive change-id hijack pointed at a different branch ref.
    let id_req = HookRequest {
        kind: "post-receive".into(),
        repo: "o/own".into(),
        actor: "writer2".into(),
        updates: vec![HookRefUpdate {
            old_oid: "0".repeat(40),
            new_oid: "5".repeat(40),
            ref_name: "refs/heads/other".into(),
        }],
        push_options: vec!["change-id=owned-hijack".into()],
        git_env: Vec::new(),
        principal: Some(writer2),
    };
    let resp = srv.cp.handle_hook(id_req).unwrap();
    assert!(
        resp.messages
            .iter()
            .any(|m| m.contains("owned by another principal")),
        "post-receive change-id hijack must be rejected: {resp:?}"
    );

    let current = srv.store.get_change("o", "own", num).unwrap();
    assert_eq!(current.title, "owner change");
    assert_eq!(current.head_oid, "1".repeat(40));
    assert_eq!(current.author.login, "writer");

    // The actual owner may still update via persona create-pull and retains
    // authorship/number.
    let (code, body) = srv.call(
        "POST",
        "/api/v1/persona/repos/o/own/pulls",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "title": "owner rename",
            "head": "feature",
            "base": "main"
        })),
    );
    assert_eq!(code, 201, "owner persona update: {body}");
    let current = srv.store.get_change("o", "own", num).unwrap();
    assert_eq!(current.title, "owner rename");
    assert_eq!(current.author.login, "writer");
    assert_eq!(current.number, num);
}

#[test]
fn dev_open_write_token_cannot_create_repo_with_closed_change_retention_seconds() {
    let srv = TestServer::start_with_tokens(AuthMode::DevOpen {});
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/repos",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "owner": "o",
            "name": "destructive-retention",
            "closed_change_retention_seconds": 1
        })),
    );
    assert_eq!(
        code, 403,
        "DevOpen Write token must not set closed_change_retention_seconds on create: {resp}"
    );
    assert!(
        srv.store.get_repo("o", "destructive-retention").is_err(),
        "rejected repo must not be persisted"
    );
    let (code, resp) = srv.call(
        "POST",
        "/api/v1/repos",
        Some("maint-secret"),
        Some(&serde_json::json!({
            "owner": "o",
            "name": "maintainer-retention",
            "closed_change_retention_seconds": 3600
        })),
    );
    assert_eq!(
        code, 201,
        "Maintainer may set closed_change_retention_seconds on create: {resp}"
    );
}

#[test]
fn hidden_refs_for_target_rejected_in_pre_receive_proc_receive_and_land() {
    let srv = TestServer::start(AuthMode::Strict {});
    let mut cfg = graft_core::model::RepoConfig::new("o", "hidden", None);
    cfg.hide_ref_prefixes = vec!["refs/heads/artifacts/".to_string()];
    srv.cp.create_repo(cfg).unwrap();

    let writer = Principal {
        kind: graft_core::model::PrincipalKind::Human,
        login: "writer".into(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: Some(Role::Write),
    };

    for bad_ref in [
        "refs/for/artifacts/internal",
        "refs/for/refs/heads/artifacts/internal",
        "refs/for/graft/internal",
        "refs/for/refs/graft/internal",
        "refs/for/",
    ] {
        let pre = srv
            .cp
            .handle_hook(HookRequest {
                kind: "pre-receive".into(),
                repo: "o/hidden".into(),
                actor: "writer".into(),
                updates: vec![HookRefUpdate {
                    old_oid: "0".repeat(40),
                    new_oid: "a".repeat(40),
                    ref_name: bad_ref.into(),
                }],
                push_options: Vec::new(),
                git_env: Vec::new(),
                principal: Some(writer.clone()),
            })
            .unwrap();
        assert!(
            !pre.allowed,
            "pre-receive must reject hidden refs/for target {bad_ref}: {pre:?}"
        );

        let proc = srv
            .cp
            .handle_hook(HookRequest {
                kind: "proc-receive".into(),
                repo: "o/hidden".into(),
                actor: "writer".into(),
                updates: vec![HookRefUpdate {
                    old_oid: "0".repeat(40),
                    new_oid: "a".repeat(40),
                    ref_name: bad_ref.into(),
                }],
                push_options: Vec::new(),
                git_env: Vec::new(),
                principal: Some(writer.clone()),
            })
            .unwrap();
        assert_eq!(proc.results.len(), 1);
        assert!(
            !proc.results[0].ok,
            "proc-receive must reject hidden refs/for target {bad_ref}: {proc:?}"
        );
    }
    assert!(
        srv.store
            .list_changes("o", "hidden", None)
            .unwrap()
            .is_empty(),
        "rejected hidden refs/for pushes must create zero changes"
    );

    // Defensive check in land_change_inner even if a change record already targets a hidden branch.
    let mut c = graft_cp::controlplane::zero_change();
    c.change_id = "hidden-land-target".into();
    c.title = "sneaky hidden target".into();
    c.target_branch = "artifacts/internal".into();
    c.head_oid = "b".repeat(40);
    c.state = graft_core::model::ChangeStateKind::Queued;
    let saved = srv.store.upsert_change("o", "hidden", c).unwrap();
    let err = srv
        .cp
        .land_change("o", "hidden", saved.number, "admin")
        .expect_err("land_change_inner must reject hidden target_branch");
    assert!(
        err.to_string().contains("reserved or hidden namespace"),
        "unexpected land error: {err}"
    );
}

#[test]
fn slowloris_cp_head_and_body_tricklers_timeout_within_aggregate_deadline() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "graft-cp-slowloris-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let dp = MockDp::new();
    let cp = Arc::new(ControlPlane::new(store, dp, "", "control-plane"));
    let timeouts = graft_core::tls::HttpTimeouts {
        tls_handshake: Duration::from_millis(350),
        head: Duration::from_millis(350),
        body: Duration::from_millis(350),
    };
    let srv = graft_cp::http::serve_with_timeouts(cp, "127.0.0.1:0", None, None, None, timeouts)
        .expect("bind CP server");

    // 1) Slowloris request-head trickler: sends 1 byte every 40ms without finishing headers.
    let started = Instant::now();
    let mut head_client = TcpStream::connect(srv.addr).expect("connect head trickler");
    head_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut head_writer = head_client.try_clone().unwrap();
    let trickle_head = std::thread::spawn(move || {
        let payload = b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nX-Slow: ";
        for &b in payload {
            if head_writer.write_all(&[b]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
        for _ in 0..80 {
            if head_writer.write_all(b"a").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    });
    let mut resp = Vec::new();
    let _ = head_client.read_to_end(&mut resp);
    let elapsed = started.elapsed();
    drop(head_client);
    let _ = trickle_head.join();
    let resp_text = String::from_utf8_lossy(&resp);
    assert!(
        resp_text.starts_with("HTTP/1.1 408 "),
        "CP slowloris head must return 408, got: {resp_text:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "CP slowloris head must cut off near aggregate deadline, took {elapsed:?}"
    );

    // 2) Slowloris buffered-body trickler: sends complete headers, then trickles body bytes.
    let started = Instant::now();
    let mut body_client = TcpStream::connect(srv.addr).expect("connect body trickler");
    body_client
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    body_client
        .write_all(b"POST /api/v1/repos HTTP/1.1\r\nHost: localhost\r\nContent-Length: 512\r\n\r\n")
        .unwrap();
    let mut body_writer = body_client.try_clone().unwrap();
    let trickle_body = std::thread::spawn(move || {
        for _ in 0..80 {
            if body_writer.write_all(b"{").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    });
    let mut body_resp = Vec::new();
    let _ = body_client.read_to_end(&mut body_resp);
    let body_elapsed = started.elapsed();
    drop(body_client);
    let _ = trickle_body.join();
    let body_text = String::from_utf8_lossy(&body_resp);
    assert!(
        body_text.starts_with("HTTP/1.1 408 "),
        "CP slowloris body must return 408, got: {body_text:?}"
    );
    assert!(
        body_elapsed < Duration::from_secs(2),
        "CP slowloris body must cut off near aggregate deadline, took {body_elapsed:?}"
    );

    srv.shutdown();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reserved_change_id_is_ignored_by_http_create_change() {
    let srv = TestServer::start(AuthMode::Strict {});
    srv.create_repo("o", "reserved-id");
    for (idx, reserved) in ["gh-pr-7", "peer-diverged-abc", "chg-99"]
        .iter()
        .enumerate()
    {
        let (code, body) = srv.call(
            "POST",
            "/api/v1/repos/o/reserved-id/changes",
            Some("writer-secret"),
            Some(&serde_json::json!({
                "change_id": reserved,
                "title": format!("change {idx}"),
                "source_ref": format!("refs/heads/r{idx}"),
                "head_oid": "1".repeat(40)
            })),
        );
        assert_eq!(code, 201, "create change {reserved}: {body}");
        let assigned = body["change_id"].as_str().unwrap_or("");
        assert_ne!(
            assigned, *reserved,
            "caller must not be able to claim reserved change_id {reserved}"
        );
        assert!(
            assigned.starts_with("chg-"),
            "store must assign a generated change_id, got {assigned:?}"
        );
    }

    // Non-reserved caller change ids remain supported and unique.
    let (code, created) = srv.call(
        "POST",
        "/api/v1/repos/o/reserved-id/changes",
        Some("writer-secret"),
        Some(&serde_json::json!({
            "change_id": "Icustom-42",
            "title": "custom id",
            "source_ref": "refs/heads/custom",
            "head_oid": "2".repeat(40)
        })),
    );
    assert_eq!(code, 201, "custom change id create: {created}");
    assert_eq!(created["change_id"], "Icustom-42");
}
