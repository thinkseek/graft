mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;

use graft_cp::{ControlPlane, ShadowSyncOptions, Store};

use common::MockDp;

fn pr_json(number: i64) -> String {
    format!(
        "{{\"number\":{number},\"title\":\"PR {number}\",\"draft\":false,\
\"html_url\":\"https://github.com/o/r/pull/{number}\",\
\"updated_at\":\"2026-01-01T00:00:00Z\",\"user\":{{\"login\":\"dev{number}\"}},\
\"head\":{{\"ref\":\"branch-{number}\",\"sha\":\"head{number}\"}},\
\"base\":{{\"ref\":\"main\",\"sha\":\"base{number}\"}}}}"
    )
}

fn start_fake_github() -> (String, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let base_for_thread = base.clone();
    let handle = std::thread::spawn(move || {
        // Expected connections: page1, page2 (first sync), then page1 304.
        for _ in 0..3 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let mut if_none_match = String::new();
            loop {
                let mut line = String::new();
                let n = reader.read_line(&mut line).unwrap();
                if n == 0 || line == "\r\n" || line == "\n" {
                    break;
                }
                if let Some((k, v)) = line.trim().split_once(':')
                    && k.eq_ignore_ascii_case("if-none-match")
                {
                    if_none_match = v.trim().to_string();
                }
            }
            let mut stream = reader.into_inner();
            let is_page2 = request_line.contains("page=2");
            if if_none_match.contains("e1") && !is_page2 {
                let resp = "HTTP/1.1 304 Not Modified\r\nETag: \"e1\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
                continue;
            }
            let body = if is_page2 {
                let prs: Vec<String> = (101..=105).map(pr_json).collect();
                format!("[{}]", prs.join(","))
            } else {
                let prs: Vec<String> = (1..=100).map(pr_json).collect();
                let link = format!("<{base_for_thread}/repos/o/r/pulls?page=2>; rel=\"next\"");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"e1\"\r\nLink: {link}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    prs.join(",").len() + 2
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(format!("[{}]", prs.join(",")).as_bytes());
                let _ = stream.flush();
                continue;
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.flush();
        }
    });
    (base, handle)
}

#[test]
fn paginates_beyond_100_and_honors_etag_304() {
    let (base, server) = start_fake_github();

    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "graft-cp-gh-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let dp = MockDp::new();
    let cp = ControlPlane::new(store.clone(), dp, "", "control-plane").with_github_api_base(base);
    cp.create_repo(graft_core::model::RepoConfig::new(
        "o",
        "r",
        Some("https://github.com/o/r.git".to_string()),
    ))
    .unwrap();

    let opts = ShadowSyncOptions {
        max_prs: 105,
        ..ShadowSyncOptions::default()
    };
    let first = cp.shadow_sync("o", "r", opts.clone()).unwrap();
    assert!(!first.etag_hit, "first fetch is a 200, not an etag hit");
    let changes = store.list_changes("o", "r", None).unwrap();
    assert_eq!(
        changes.len(),
        105,
        "Link pagination must collect all 105 PRs"
    );

    let second = cp.shadow_sync("o", "r", opts).unwrap();
    assert!(second.etag_hit, "second call must use If-None-Match -> 304");

    let _ = std::fs::remove_dir_all(&dir);
    drop(server);
}

#[test]
fn shadow_sync_matches_gh_pr_change_id_and_skips_terminal_prs() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let handle = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
            }
            let body = format!("[{},{}]", pr_json(1), pr_json(2));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut stream = reader.into_inner();
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.flush();
        }
    });

    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "graft-cp-gh-id-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let dp = MockDp::new();
    let cp = ControlPlane::new(store.clone(), dp, "", "control-plane").with_github_api_base(base);
    cp.create_repo(graft_core::model::RepoConfig::new(
        "o",
        "r",
        Some("https://github.com/o/r.git".to_string()),
    ))
    .unwrap();

    // Local non-GitHub change occupying server number 1 must never be
    // clobbered by GitHub PR #1.
    let mut local = graft_cp::controlplane::zero_change();
    local.change_id = "local-1".into();
    local.title = "local change".into();
    local.source_ref = "refs/heads/local".into();
    local.target_branch = "main".into();
    local.head_oid = "a".repeat(40);
    let local_saved = store.upsert_change("o", "r", local).unwrap();
    assert_eq!(local_saved.number, 1);

    // An already-Merged gh-pr-2 change must be skipped, not abort the batch.
    let mut merged = graft_cp::controlplane::zero_change();
    merged.change_id = "gh-pr-2".into();
    merged.title = "already merged".into();
    merged.source_ref = "refs/heads/branch-2".into();
    merged.target_branch = "main".into();
    merged.head_oid = "b".repeat(40);
    merged.state = graft_core::model::ChangeStateKind::Merged;
    merged.merged_commit_oid = "c".repeat(40);
    let merged_saved = store.upsert_change("o", "r", merged).unwrap();

    let status = cp
        .shadow_sync("o", "r", ShadowSyncOptions::default())
        .unwrap();
    assert_eq!(status.last_error, "");
    let changes = store.list_changes("o", "r", None).unwrap();
    let local_after = changes
        .iter()
        .find(|c| c.change_id == "local-1")
        .expect("local change preserved");
    assert_eq!(local_after.number, local_saved.number);
    assert_eq!(local_after.title, "local change");
    assert_eq!(local_after.head_oid, "a".repeat(40));

    let merged_after = changes
        .iter()
        .find(|c| c.change_id == "gh-pr-2")
        .expect("merged gh-pr preserved");
    assert_eq!(
        merged_after.state,
        graft_core::model::ChangeStateKind::Merged
    );
    assert_eq!(merged_after.merged_commit_oid, "c".repeat(40));
    assert_eq!(merged_after.number, merged_saved.number);

    let pr1 = changes
        .iter()
        .find(|c| c.change_id == "gh-pr-1")
        .expect("PR #1 projected");
    assert_ne!(pr1.number, local_saved.number, "PR #1 must not collide");
    assert_eq!(pr1.state, graft_core::model::ChangeStateKind::Open);

    let ok = store.metrics_rows()[0].snapshot.counters.shadow_sync_ok;
    assert_eq!(ok, 1);
    let _ = std::fs::remove_dir_all(&dir);
    drop(handle);
}

#[test]
fn shadow_sync_falls_back_to_cfg_github_repo_when_opts_empty() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    let captured = Arc::new(std::sync::Mutex::new(String::new()));
    let captured_for_thread = captured.clone();
    let handle = std::thread::spawn(move || {
        if let Ok((stream, _)) = listener.accept() {
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            let _ = reader.read_line(&mut line);
            *captured_for_thread.lock().unwrap() = line;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
            }
            let body = "[]";
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let mut stream = reader.into_inner();
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body.as_bytes());
            let _ = stream.flush();
        }
    });

    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "graft-cp-gh-fallback-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let dp = MockDp::new();
    let cp = ControlPlane::new(store, dp, "", "control-plane").with_github_api_base(base);
    let mut cfg = graft_core::model::RepoConfig::new(
        "o",
        "fallback",
        Some("https://gitlab.com/o/fallback.git".to_string()),
    );
    cfg.github_repo = "acme/fallback".to_string();
    cp.create_repo(cfg).unwrap();

    let status = cp
        .shadow_sync("o", "fallback", ShadowSyncOptions::default())
        .unwrap();
    assert_eq!(status.last_error, "");
    let req_line = captured.lock().unwrap().clone();
    assert!(
        req_line.contains("/repos/acme/fallback/pulls"),
        "shadow sync must fall back to cfg.github_repo before upstream_url parsing: {req_line:?}"
    );

    // Malformed opts override rejected before touching the Data Plane.
    let err = cp
        .shadow_sync(
            "o",
            "fallback",
            ShadowSyncOptions {
                github_repo: "../bad".to_string(),
                ..ShadowSyncOptions::default()
            },
        )
        .expect_err("invalid github_repo override must be rejected");
    assert!(
        matches!(err, graft_cp::CpError::Invalid(_)),
        "unexpected error: {err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    drop(handle);
}
