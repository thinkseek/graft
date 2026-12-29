//! Integration tests for the pre-encoded `(raw, gzip)` Control Plane HTTP
//! read cache: wire parity, zero redundant DP calls on warm hits, immediate
//! invalidation on store/ref mutations, hidden-ref enforcement, and RBAC.

mod common;

use std::collections::{BTreeMap, HashSet};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use flate2::read::GzDecoder;
use graft_core::model::{
    AuthMode, Change, ChangeStateKind, Mergeability, MergeabilityKind, Principal, PrincipalKind,
    RepoConfig, Role, ShadowSnapshot, ShadowStatus, Timestamp,
};
use graft_cp::{ControlPlane, Store, serve};

use common::MockDp;

struct Harness {
    addr: SocketAddr,
    _server: graft_cp::BoundServer,
    cp: Arc<ControlPlane>,
    dp: Arc<MockDp>,
    dir: PathBuf,
}

impl Harness {
    fn start(auth_mode: AuthMode) -> Self {
        let mut dir = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!(
            "graft-cp-read-cache-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir).unwrap());
        let dp = MockDp::new();
        let mut cp = ControlPlane::new(store, dp.clone(), "", "control-plane");
        cp.auth_mode = auth_mode;
        let cp = Arc::new(cp);
        let server = serve(cp.clone(), "127.0.0.1:0", None).unwrap();
        let addr = server.addr;
        Self {
            addr,
            _server: server,
            cp,
            dp,
            dir,
        }
    }

    fn get(&self, path: &str, headers: &[(&str, &str)]) -> HttpResp {
        raw_http(self.addr, "GET", path, headers, b"")
    }

    fn dp_count(&self, name: &str) -> usize {
        self.dp
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.as_str() == name)
            .count()
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct HttpResp {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn decoded_body(&self) -> Vec<u8> {
        if self
            .header("content-encoding")
            .is_some_and(|v| v.eq_ignore_ascii_case("gzip"))
        {
            let mut dec = GzDecoder::new(&self.body[..]);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).unwrap();
            out
        } else {
            self.body.clone()
        }
    }
}

fn raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> HttpResp {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        s.write_all(body).unwrap();
    }
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("missing HTTP header terminator");
    let head = String::from_utf8_lossy(&raw[..split]);
    let mut lines = head.split("\r\n");
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let parsed_headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();
    HttpResp {
        status,
        headers: parsed_headers,
        body: raw[split + 4..].to_vec(),
    }
}

fn sample_change(number: i64, title: &str, base_oid: &str, head_oid: &str) -> Change {
    let touched: Vec<String> = (0..40)
        .map(|i| format!("crates/pkg/src/module_{i:02}.rs"))
        .collect();
    Change {
        number,
        change_id: format!("chg-{number}"),
        title: title.to_string(),
        source_ref: format!("refs/heads/feat-{number}"),
        target_branch: "main".to_string(),
        base_oid: base_oid.to_string(),
        head_oid: head_oid.to_string(),
        state: ChangeStateKind::Open,
        draft: false,
        author: Principal {
            login: "alice".to_string(),
            kind: PrincipalKind::Human,
            agent_id: String::new(),
            machine_id: String::new(),
            session_id: String::new(),
            role: None,
        },
        claim_issue: String::new(),
        touched_paths: touched,
        deleted_paths: vec!["crates/pkg/src/old.rs".to_string()],
        blast_modules: vec!["pkg".to_string()],
        core_paths: Vec::new(),
        hotspot_hits: Vec::new(),
        protected_hits: Vec::new(),
        mergeability: Mergeability {
            kind: MergeabilityKind::Clean,
            base_oid: base_oid.to_string(),
            head_oid: head_oid.to_string(),
            result_tree_oid: String::new(),
            conflict_paths: Vec::new(),
            mechanical_only: false,
            reason: String::new(),
        },
        train_position: 0,
        speculative_tree_oid: String::new(),
        speculative_commit_oid: String::new(),
        train_evicted_head_oid: String::new(),
        merged_commit_oid: String::new(),
        upstream_url: String::new(),
        upstream_pr_number: 0,
        updated_at: Timestamp::parse("2026-12-29T00:00:00Z").unwrap(),
    }
}

fn sample_snapshot(synced_at: Timestamp) -> ShadowSnapshot {
    ShadowSnapshot {
        synced_at,
        base_oid: "1".repeat(40),
        repo_disk_bytes: 1024,
        hidden_ref_count: 1,
        open_pr_count: 2,
        conflict_pr_count: 0,
        overlap_pair_count: 0,
        hotspot_contention: 0,
        train_clean_count: 2,
        train_blocked_count: 0,
        etag_hit: true,
        pruned_pr_refs: 0,
        sync_duration_ms: 120,
        alerted_prs: Vec::new(),
    }
}

#[test]
fn http_read_cache_parity_hits_and_invalidation() {
    let h = Harness::start(AuthMode::DevOpen {});
    let mut cfg = RepoConfig::new("org", "demo", None);
    cfg.hide_ref_prefixes = vec!["refs/graft/".to_string()];
    let cfg = h.cp.store.create_repo(cfg).unwrap();

    let oid1 = "1".repeat(40);
    let oid2 = "2".repeat(40);
    let head1 = "a".repeat(40);
    *h.dp.resolve_ref_oid_override.lock().unwrap() = Some(oid1.clone());

    h.cp.store
        .upsert_change("org", "demo", sample_change(1, "first", &oid1, &head1))
        .unwrap();

    // 1. GET /changes: raw vs gzip parity, compact strips touched/deleted, mutation invalidates.
    let raw1 = h.get("/api/v1/repos/org/demo/changes", &[]);
    assert_eq!(raw1.status, 200);
    assert!(raw1.header("content-encoding").is_none());
    let gz1 = h.get(
        "/api/v1/repos/org/demo/changes",
        &[("Accept-Encoding", "gzip")],
    );
    assert_eq!(gz1.status, 200);
    assert_eq!(gz1.header("content-encoding"), Some("gzip"));
    assert_eq!(gz1.header("vary"), Some("Accept-Encoding"));
    assert_eq!(raw1.body, gz1.decoded_body());
    // Second gzip read hits cache with byte-identical wire payload.
    let gz2 = h.get(
        "/api/v1/repos/org/demo/changes",
        &[("Accept-Encoding", "gzip")],
    );
    assert_eq!(gz2.body, gz1.body);

    // Compact projection omits touched_paths / deleted_paths without cloning them.
    let compact = h.get(
        "/api/v1/repos/org/demo/changes?state=open&compact=1&limit=10",
        &[],
    );
    assert_eq!(compact.status, 200);
    let items: Vec<Change> = serde_json::from_slice(&compact.body).unwrap();
    assert_eq!(items.len(), 1);
    assert!(items[0].touched_paths.is_empty());
    assert!(items[0].deleted_paths.is_empty());

    // Mutating the repo bumps repo_rev and invalidates /changes immediately.
    h.cp.store
        .upsert_change("org", "demo", sample_change(2, "second", &oid1, &head1))
        .unwrap();
    let gz3 = h.get(
        "/api/v1/repos/org/demo/changes",
        &[("Accept-Encoding", "gzip")],
    );
    let after: Vec<Change> = serde_json::from_slice(&gz3.decoded_body()).unwrap();
    assert_eq!(after.len(), 2);

    // 2. Shadow status (404 not cached) & shadow report invalidation on WAL finalize.
    let no_shadow = h.get("/api/v1/repos/org/demo/shadow/status", &[]);
    assert_eq!(no_shadow.status, 404);
    let ts1 = Timestamp::parse("2026-12-29T01:00:00Z").unwrap();
    let mut status = ShadowStatus::empty_for(&cfg);
    status.last_sync_at = ts1.clone();
    status.open_pr_count = 2;
    let snap = sample_snapshot(ts1);
    h.cp.store
        .finalize_shadow_sync(
            "org",
            "demo",
            status.clone(),
            snap.clone(),
            &BTreeMap::new(),
            &HashSet::new(),
        )
        .unwrap();
    let s1 = h.get("/api/v1/repos/org/demo/shadow/status", &[]);
    assert_eq!(s1.status, 200);
    let rep1 = h.get("/api/v1/repos/org/demo/shadow/report", &[]);
    assert_eq!(rep1.status, 200);
    assert!(String::from_utf8_lossy(&rep1.body).contains("\"samples_count\":1"));
    // Second finalize invalidates immediately.
    let mut status2 = status;
    status2.open_pr_count = 3;
    h.cp.store
        .finalize_shadow_sync(
            "org",
            "demo",
            status2,
            snap,
            &BTreeMap::new(),
            &HashSet::new(),
        )
        .unwrap();
    let rep2 = h.get("/api/v1/repos/org/demo/shadow/report", &[]);
    assert!(String::from_utf8_lossy(&rep2.body).contains("\"samples_count\":2"));

    // 3. /changes/1/diff: second call hits HTTP cache and skips dp.patch_diff.
    let diff_before = h.dp_count("patch_diff");
    let d1 = h.get("/api/v1/repos/org/demo/changes/1/diff", &[]);
    let d2 = h.get("/api/v1/repos/org/demo/changes/1/diff", &[]);
    assert_eq!(d1.status, 200);
    assert_eq!(d1.body, d2.body);
    assert_eq!(h.dp_count("patch_diff"), diff_before + 1);

    // 4. /radar & /train: warm hits skip DP work, advancing ref invalidates immediately.
    let r1 = h.get("/api/v1/repos/org/demo/radar", &[]);
    assert_eq!(r1.status, 200);
    let diff_after_r1 = h.dp_count("diff");
    let r2 = h.get("/api/v1/repos/org/demo/radar", &[]);
    assert_eq!(r2.body, r1.body);
    assert_eq!(h.dp_count("diff"), diff_after_r1);

    let t1 = h.get("/api/v1/repos/org/demo/train", &[]);
    assert_eq!(t1.status, 200);
    let mt_after_t1 = h.dp_count("batch_merge_tree");
    let t2 = h.get("/api/v1/repos/org/demo/train", &[]);
    assert_eq!(t2.body, t1.body);
    assert_eq!(h.dp_count("batch_merge_tree"), mt_after_t1);

    *h.dp.resolve_ref_oid_override.lock().unwrap() = Some(oid2.clone());
    let t3 = h.get("/api/v1/repos/org/demo/train", &[]);
    assert_eq!(t3.status, 200);
    assert!(String::from_utf8_lossy(&t3.body).contains(&oid2));

    // 5. /tree & /blob: warm hits skip DP, DP fetch is pinned to the resolved OID
    // (eliminating ABA ref-toggle cache poisoning) while preserving caller `rev`.
    h.dp.browse_revs.lock().unwrap().clear();
    let tree_before = h.dp_count("list_tree");
    let tr1 = h.get("/api/v1/repos/org/demo/tree?ref=main", &[]);
    let tr2 = h.get("/api/v1/repos/org/demo/tree?ref=main", &[]);
    assert_eq!(tr1.status, 200);
    assert_eq!(tr1.body, tr2.body);
    assert!(tr1.header("cache-control").is_none());
    assert!(String::from_utf8_lossy(&tr1.body).contains("\"rev\":\"main\""));
    assert_eq!(h.dp_count("list_tree"), tree_before + 1);
    assert_eq!(*h.dp.browse_revs.lock().unwrap(), vec![oid2.clone()]);

    let imm_path = format!("/api/v1/repos/org/demo/tree?ref={oid2}");
    let tr_imm1 = h.get(&imm_path, &[]);
    let tr_imm2 = h.get(&imm_path, &[]);
    assert_eq!(tr_imm1.status, 200);
    assert_eq!(
        tr_imm2.header("cache-control"),
        Some("private, max-age=31536000, immutable")
    );
    assert_eq!(h.dp_count("list_tree"), tree_before + 2);

    let hidden = h.get("/api/v1/repos/org/demo/tree?ref=refs/graft/secret", &[]);
    assert_eq!(hidden.status, 404);

    h.dp.browse_revs.lock().unwrap().clear();
    let blob_before = h.dp_count("read_blob_preview");
    let b1 = h.get("/api/v1/repos/org/demo/blob?ref=main&path=Cargo.toml", &[]);
    let b2 = h.get("/api/v1/repos/org/demo/blob?ref=main&path=Cargo.toml", &[]);
    assert_eq!(b1.status, 200);
    assert_eq!(b1.body, b2.body);
    assert!(String::from_utf8_lossy(&b1.body).contains("\"rev\":\"main\""));
    assert_eq!(h.dp_count("read_blob_preview"), blob_before + 1);
    assert_eq!(*h.dp.browse_revs.lock().unwrap(), vec![oid2.clone()]);

    // 6. Wave 2: /commits, /commits/{sha}/diff, /changes/{n}/files, /changes/{n}/commits.
    h.dp.browse_revs.lock().unwrap().clear();
    let commits_before = h.dp_count("list_commits");
    let c1 = h.get("/api/v1/repos/org/demo/commits?ref=main&limit=10", &[]);
    let c2 = h.get("/api/v1/repos/org/demo/commits?ref=main&limit=10", &[]);
    assert_eq!(c1.status, 200);
    assert_eq!(c1.body, c2.body);
    assert!(String::from_utf8_lossy(&c1.body).contains("\"rev\":\"main\""));
    assert_eq!(h.dp_count("list_commits"), commits_before + 1);
    assert_eq!(*h.dp.browse_revs.lock().unwrap(), vec![oid2.clone()]);

    let cdiff_before = h.dp_count("patch_diff");
    let cd_path = format!("/api/v1/repos/org/demo/commits/{oid2}/diff");
    let cd1 = h.get(&cd_path, &[]);
    let cd2 = h.get(&cd_path, &[]);
    assert_eq!(cd1.status, 200);
    assert_eq!(cd1.body, cd2.body);
    assert_eq!(
        cd2.header("cache-control"),
        Some("private, max-age=31536000, immutable")
    );
    assert_eq!(h.dp_count("patch_diff"), cdiff_before + 1);

    let files_before = h.dp_count("diff");
    let f1 = h.get("/api/v1/repos/org/demo/changes/1/files", &[]);
    let f2 = h.get("/api/v1/repos/org/demo/changes/1/files", &[]);
    assert_eq!(f1.status, 200);
    assert_eq!(f1.body, f2.body);
    assert_eq!(h.dp_count("diff"), files_before + 1);

    let cc_before = h.dp_count("list_commits");
    let cc1 = h.get("/api/v1/repos/org/demo/changes/1/commits", &[]);
    let cc2 = h.get("/api/v1/repos/org/demo/changes/1/commits", &[]);
    assert_eq!(cc1.status, 200);
    assert_eq!(cc1.body, cc2.body);
    assert_eq!(h.dp_count("list_commits"), cc_before + 1);
}

#[test]
fn http_read_cache_never_bypasses_strict_rbac() {
    let h = Harness::start(AuthMode::Strict {});
    h.cp.store
        .create_repo(RepoConfig::new("org", "secret", None))
        .unwrap();
    let tok_allowed = "ga_test_allowed_token_00000000000000000000000000000000";
    let tok_other = "ga_test_other_token_0000000000000000000000000000000000";
    h.cp.tokens
        .try_register_raw(
            "tok-allowed",
            tok_allowed,
            "reader",
            PrincipalKind::Human,
            Role::Read,
            vec!["org/secret".to_string()],
        )
        .unwrap();
    h.cp.tokens
        .try_register_raw(
            "tok-other",
            tok_other,
            "other",
            PrincipalKind::Human,
            Role::Read,
            vec!["org/other".to_string()],
        )
        .unwrap();

    // Warm the cache with an authorized token.
    let ok = h.get(
        "/api/v1/repos/org/secret/changes",
        &[("Authorization", &format!("Bearer {tok_allowed}"))],
    );
    assert_eq!(ok.status, 200);

    // Anonymous and out-of-scope tokens must still be denied before cache lookup.
    let anon = h.get("/api/v1/repos/org/secret/changes", &[]);
    assert_eq!(anon.status, 401);
    let wrong = h.get(
        "/api/v1/repos/org/secret/changes",
        &[("Authorization", &format!("Bearer {tok_other}"))],
    );
    assert_eq!(wrong.status, 403);
}
