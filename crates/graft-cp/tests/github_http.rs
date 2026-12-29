mod common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;

use graft_cp::{ControlPlane, ShadowSyncOptions, Store};

use common::MockDp;

/// Re-exec this test in a child process with `GRAFT_ALLOW_LOCAL_UPSTREAM=1`
/// so loopback mock GitHub fixtures opt in without racing on process env.
fn allow_local_upstream() -> bool {
    if std::env::var("GRAFT_ALLOW_LOCAL_UPSTREAM").is_ok_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    }) {
        return true;
    }
    let name = std::thread::current()
        .name()
        .expect("test thread name")
        .to_string();
    let out = std::process::Command::new(std::env::current_exe().expect("test exe"))
        .arg("--exact")
        .arg(&name)
        .env("GRAFT_ALLOW_LOCAL_UPSTREAM", "1")
        .output()
        .expect("spawn child test");
    assert!(
        out.status.success(),
        "child test {name} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    false
}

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
    if !allow_local_upstream() {
        return;
    }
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
    if !allow_local_upstream() {
        return;
    }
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
    if !allow_local_upstream() {
        return;
    }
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

#[test]
fn reconcile_disappeared_prs_preserves_truncated_and_transient_error_prs_and_leases() {
    if !allow_local_upstream() {
        return;
    }
    use graft_core::model::{ChangeStateKind, Lease, LeaseScopeKind, Principal, PrincipalKind};
    use std::time::Duration;

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{port}");
    // Serve 2 syncs:
    // - Sync 1: /pulls?state=open -> [], individual /pulls/{6..=25} -> 200 closed (20 lookups)
    // - Sync 2: /pulls?state=open -> [], /pulls/101 -> 503, /pulls/102 -> 404, /pulls/103 -> 200 closed
    let handle = std::thread::spawn(move || {
        let mut served = 0usize;
        while served < 64 {
            let Ok((stream, _)) = listener.accept() else {
                break;
            };
            served += 1;
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut req_line = String::new();
            if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
                continue;
            }
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).unwrap_or(0) == 0 || h == "\r\n" || h == "\n" {
                    break;
                }
            }
            let target = req_line.split_whitespace().nth(1).unwrap_or("");
            let (status_line, body) = if target.contains("/pulls?") {
                ("HTTP/1.1 200 OK", "[]".to_string())
            } else if target.ends_with("/pulls/101") {
                (
                    "HTTP/1.1 503 Service Unavailable",
                    r#"{"message":"transient upstream outage"}"#.to_string(),
                )
            } else if target.ends_with("/pulls/102") {
                (
                    "HTTP/1.1 404 Not Found",
                    r#"{"message":"Not Found"}"#.to_string(),
                )
            } else if let Some(num_str) = target.rsplit('/').next()
                && let Ok(num) = num_str.parse::<i64>()
            {
                let closed = format!(
                    "{{\"number\":{num},\"title\":\"PR {num}\",\"state\":\"closed\",\"draft\":false,\
\"html_url\":\"https://github.com/o/r/pull/{num}\",\
\"updated_at\":\"2026-01-02T00:00:00Z\",\"user\":{{\"login\":\"dev{num}\"}},\
\"head\":{{\"ref\":\"branch-{num}\",\"sha\":\"head{num}\"}},\
\"base\":{{\"ref\":\"main\",\"sha\":\"base{num}\"}}}}"
                );
                ("HTTP/1.1 200 OK", closed)
            } else {
                ("HTTP/1.1 404 Not Found", "{}".to_string())
            };
            let head = format!(
                "{status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
        "graft-cp-gh-disappeared-{}-{}",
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

    let seed_pr_with_lease = |repo: &str, pr_num: i64| {
        let holder = Principal {
            kind: PrincipalKind::Agent,
            login: format!("agent-{pr_num}"),
            agent_id: String::new(),
            machine_id: String::new(),
            session_id: String::new(),
            role: None,
        };
        let mut c = graft_cp::controlplane::zero_change();
        c.change_id = format!("gh-pr-{pr_num}");
        c.title = format!("PR {pr_num}");
        c.source_ref = format!("refs/heads/branch-{pr_num}");
        c.target_branch = "main".into();
        c.head_oid = format!("{pr_num:040x}");
        c.state = ChangeStateKind::Open;
        c.author = holder.clone();
        let saved = store.upsert_change("o", repo, c).unwrap();
        let lease = Lease {
            id: String::new(),
            scope_kind: LeaseScopeKind::Issue,
            scope_value: saved.number.to_string(),
            holder,
            acquired_at: graft_core::model::Timestamp::now_utc(),
            expires_at: graft_core::model::Timestamp::now_utc(),
        };
        store
            .claim_lease("o", repo, lease, Duration::from_secs(600))
            .unwrap();
        saved.number
    };

    // Part A: >20 disappeared PRs — top 20 (#6..=#25) verified closed, remaining 5 (#1..=#5) preserved Open + leases intact.
    cp.create_repo(graft_core::model::RepoConfig::new(
        "o",
        "cap20",
        Some("https://github.com/o/cap20.git".to_string()),
    ))
    .unwrap();
    let mut num_to_change = std::collections::HashMap::new();
    for pr_num in 1..=25 {
        let ch_num = seed_pr_with_lease("cap20", pr_num);
        num_to_change.insert(pr_num, ch_num);
    }
    let status = cp
        .shadow_sync("o", "cap20", ShadowSyncOptions::default())
        .unwrap();
    assert_eq!(status.last_error, "");
    let changes = store.list_changes("o", "cap20", None).unwrap();
    let leases = store.list_leases("o", "cap20").unwrap();
    for pr_num in 1..=5 {
        let ch = changes
            .iter()
            .find(|c| c.change_id == format!("gh-pr-{pr_num}"))
            .unwrap();
        assert_eq!(
            ch.state,
            ChangeStateKind::Open,
            "unverified PR #{pr_num} beyond 20-lookup cap must remain Open"
        );
        let ch_num = num_to_change[&pr_num].to_string();
        assert!(
            leases.iter().any(|l| l.scope_value == ch_num),
            "lease for preserved PR #{pr_num} must not be released"
        );
    }
    for pr_num in 6..=25 {
        let ch = changes
            .iter()
            .find(|c| c.change_id == format!("gh-pr-{pr_num}"))
            .unwrap();
        assert_eq!(
            ch.state,
            ChangeStateKind::Closed,
            "GitHub-confirmed closed PR #{pr_num} must be Closed"
        );
        let ch_num = num_to_change[&pr_num].to_string();
        assert!(
            !leases.iter().any(|l| l.scope_value == ch_num),
            "lease for confirmed closed PR #{pr_num} must be released"
        );
    }

    // Part B: transient 503 preserves PR #101 Open + lease intact; 404 (#102) and confirmed closed (#103) close + release leases.
    cp.create_repo(graft_core::model::RepoConfig::new(
        "o",
        "transient",
        Some("https://github.com/o/transient.git".to_string()),
    ))
    .unwrap();
    let ch101 = seed_pr_with_lease("transient", 101);
    let ch102 = seed_pr_with_lease("transient", 102);
    let ch103 = seed_pr_with_lease("transient", 103);
    let status = cp
        .shadow_sync("o", "transient", ShadowSyncOptions::default())
        .unwrap();
    assert_eq!(status.last_error, "");
    assert_eq!(
        store.get_change("o", "transient", ch101).unwrap().state,
        ChangeStateKind::Open,
        "PR #101 with transient 503 fetch error must remain Open"
    );
    assert_eq!(
        store.get_change("o", "transient", ch102).unwrap().state,
        ChangeStateKind::Closed,
        "PR #102 confirmed 404 must be Closed"
    );
    assert_eq!(
        store.get_change("o", "transient", ch103).unwrap().state,
        ChangeStateKind::Closed,
        "PR #103 confirmed closed must be Closed"
    );
    let leases_b = store.list_leases("o", "transient").unwrap();
    assert!(
        leases_b.iter().any(|l| l.scope_value == ch101.to_string()),
        "lease on transient-error PR #101 must remain intact"
    );
    assert!(
        !leases_b.iter().any(|l| l.scope_value == ch102.to_string()),
        "lease on 404 PR #102 must be released"
    );
    assert!(
        !leases_b.iter().any(|l| l.scope_value == ch103.to_string()),
        "lease on closed PR #103 must be released"
    );

    let _ = std::fs::remove_dir_all(&dir);
    drop(handle);
}

#[test]
fn shadow_sync_reopens_unsynced_local_closed_gh_pr_change() {
    if !allow_local_upstream() {
        return;
    }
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
            let body = format!("[{}]", pr_json(5));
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
        "graft-cp-gh-local-closed-{}-{}",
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

    // A local (non-synced) Closed row squatting gh-pr-5 must not suppress
    // mirroring the live upstream PR #5.
    let mut local = graft_cp::controlplane::zero_change();
    local.change_id = "gh-pr-5".into();
    local.title = "local closed".into();
    local.source_ref = "refs/heads/old".into();
    local.target_branch = "main".into();
    local.head_oid = "a".repeat(40);
    local.state = graft_core::model::ChangeStateKind::Closed;
    store.upsert_change("o", "r", local).unwrap();

    let status = cp
        .shadow_sync("o", "r", ShadowSyncOptions::default())
        .unwrap();
    assert_eq!(status.last_error, "");
    let changes = store.list_changes("o", "r", None).unwrap();
    let mirrored = changes
        .iter()
        .find(|c| c.change_id == "gh-pr-5")
        .expect("upstream PR #5 must be mirrored");
    assert_eq!(
        mirrored.state,
        graft_core::model::ChangeStateKind::Open,
        "local closed row must not suppress upstream PR mirroring: {mirrored:?}"
    );
    assert!(
        !mirrored.upstream_url.is_empty(),
        "mirrored PR must carry upstream provenance: {mirrored:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    drop(handle);
}

#[test]
fn shadow_sync_missing_non_default_target_skips_empty_tree_diff() {
    if !allow_local_upstream() {
        return;
    }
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
            let pr = format!(
                "{{\"number\":42,\"title\":\"Stacked PR\",\"draft\":false,\
\"html_url\":\"https://github.com/o/r/pull/42\",\
\"updated_at\":\"2026-01-01T00:00:00Z\",\"user\":{{\"login\":\"dev42\"}},\
\"head\":{{\"ref\":\"feat/child\",\"sha\":\"{}\"}},\
\"base\":{{\"ref\":\"feat/missing-parent\",\"sha\":\"{}\"}}}}",
                "c".repeat(40),
                "d".repeat(40)
            );
            let body = format!("[{pr}]");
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
        "graft-cp-gh-missing-target-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let dp = MockDp::new();
    *dp.resolve_ref_not_found.lock().unwrap() = true;
    let cp = ControlPlane::new(store.clone(), dp.clone(), "", "control-plane")
        .with_github_api_base(base);
    cp.create_repo(graft_core::model::RepoConfig::new(
        "o",
        "r",
        Some("https://github.com/o/r.git".to_string()),
    ))
    .unwrap();

    let status = cp
        .shadow_sync("o", "r", ShadowSyncOptions::default())
        .unwrap();
    assert_eq!(status.last_error, "");
    let mirrored = store
        .list_changes("o", "r", None)
        .unwrap()
        .into_iter()
        .find(|c| c.change_id == "gh-pr-42")
        .expect("stacked PR #42 must be mirrored");
    assert_eq!(
        mirrored.mergeability.kind,
        graft_core::model::MergeabilityKind::Unchecked
    );
    assert!(
        mirrored
            .mergeability
            .reason
            .contains("target branch feat/missing-parent does not exist"),
        "unexpected reason: {}",
        mirrored.mergeability.reason
    );
    assert!(
        mirrored.touched_paths.is_empty(),
        "missing target branch must not populate touched_paths via empty-tree diff: {:?}",
        mirrored.touched_paths
    );
    assert!(
        !dp.calls.lock().unwrap().iter().any(|c| c == "diff"),
        "dp.diff must not be invoked when target branch does not exist"
    );
    let _ = std::fs::remove_dir_all(&dir);
    drop(handle);
}
