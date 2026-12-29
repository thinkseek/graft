use graft_core::model::RepoConfig;
use graft_cp::Store;

#[test]
fn deferred_metrics_merge_in_reads_and_flush_on_durable_write() {
    let mut dir = std::env::temp_dir();
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    dir.push(format!(
        "graft-cp-deferred-metrics-{}-{ns}",
        std::process::id()
    ));
    let store = Store::open(&dir).unwrap();
    store
        .create_repo(RepoConfig::new("o", "deferred-metrics", None))
        .unwrap();
    store
        .bump_metrics_deferred("o", "deferred-metrics", |m| m.git_fetches += 1)
        .unwrap();
    store
        .bump_metrics_deferred("o", "deferred-metrics", |m| m.git_fetches += 2)
        .unwrap();
    store
        .bump_metrics_deferred("o", "deferred-metrics", |m| m.git_pushes += 3)
        .unwrap();
    let rows = store.metrics_rows();
    assert_eq!(rows[0].snapshot.counters.git_fetches, 3);
    assert_eq!(rows[0].snapshot.counters.git_pushes, 3);

    // Next durable runtime sidecar write flushes pending deltas exactly once.
    store.next_ref_epoch("o", "deferred-metrics").unwrap();
    let rows = store.metrics_rows();
    assert_eq!(rows[0].snapshot.counters.git_fetches, 3);
    assert_eq!(rows[0].snapshot.counters.git_pushes, 3);

    let reopened = Store::open(&dir).unwrap();
    let rows = reopened.metrics_rows();
    assert_eq!(rows[0].snapshot.counters.git_fetches, 3);
    assert_eq!(rows[0].snapshot.counters.git_pushes, 3);

    store
        .bump_metrics_deferred("o", "deferred-metrics", |m| m.git_fetches += 4)
        .unwrap();
    store.flush_metrics("o", "deferred-metrics").unwrap();
    assert_eq!(store.metrics_rows()[0].snapshot.counters.git_fetches, 7);
    let reopened2 = Store::open(&dir).unwrap();
    assert_eq!(reopened2.metrics_rows()[0].snapshot.counters.git_fetches, 7);
    let _ = std::fs::remove_dir_all(&dir);
}
