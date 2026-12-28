mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use graft_core::model::{AuthMode, Principal, PrincipalKind, RepoConfig, Role};
use graft_core::wire::UpdateRefRequest;
use graft_cp::{ControlPlane, Store, serve};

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
                "tok-admin",
                "admin-secret",
                "admin",
                PrincipalKind::Human,
                Role::Admin,
                Vec::new(),
            )
            .unwrap();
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
            "head_oid": "h1"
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
            "head_oid": "h2",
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
            "head_oid": "h1",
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
            "head_oid": "h3",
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
