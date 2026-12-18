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
