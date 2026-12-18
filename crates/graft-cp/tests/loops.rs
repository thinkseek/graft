mod common;

use std::sync::Arc;
use std::time::Duration;

use graft_cp::{ControlPlane, GitHubApiMode, ShadowSyncOptions, Store};

use common::MockDp;

#[test]
fn background_loops_start_run_and_stop() {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "graft-cp-loop-{}-{}",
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
    cp.create_repo(graft_core::model::RepoConfig::new(
        "o",
        "r",
        Some("https://github.com/o/r.git".to_string()),
    ))
    .unwrap();

    let opts = ShadowSyncOptions {
        github_api: GitHubApiMode::Disabled,
        ..ShadowSyncOptions::default()
    };
    // Method form on Arc; run one immediate pass (GitHub disabled -> mock DP).
    let shadow = cp.start_shadow_loop(Duration::from_secs(3600), true, opts);
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        if cp
            .store
            .get_shadow_report("o", "r")
            .map(|r| r.samples_count >= 1)
            .unwrap_or(false)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    shadow.stop();
    shadow.join();

    let maint = cp.start_maintenance_loop(Duration::from_secs(3600), 3600);
    maint.stop();
    maint.join();

    // The immediate shadow pass recorded a status/sample via the mock DP.
    let status = cp.store.get_shadow("o", "r").unwrap();
    assert_eq!(status.base_oid, "b".repeat(40));
    let report = cp.store.get_shadow_report("o", "r").unwrap();
    assert!(report.samples_count >= 1);

    let _ = std::fs::remove_dir_all(&dir);
}
