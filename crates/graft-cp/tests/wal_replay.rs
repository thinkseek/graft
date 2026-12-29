use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use graft_core::model::{
    ArtifactMeta, Attestation, AttestationVerdictKind, Change, ChangeStateKind, Lease,
    LeaseScopeKind, Mergeability, MergeabilityKind, Principal, PrincipalKind, ProtectedApproval,
    PullComment, PullReview, RepoConfig, ReviewStateKind, ShadowSnapshot, ShadowStatus, Timestamp,
};
use graft_cp::error::CpError;
use graft_cp::store::{AttestationPatch, LeaseReleaseAuth, Store};

fn temp_dir(tag: &str) -> PathBuf {
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("graft-cp-{tag}-{}-{ns}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn alice() -> Principal {
    Principal {
        kind: PrincipalKind::Human,
        login: "alice".into(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: None,
    }
}

fn blank_change(title: &str, head: &str, base: &str) -> Change {
    Change {
        number: 0,
        change_id: String::new(),
        title: title.into(),
        source_ref: String::new(),
        target_branch: "main".into(),
        base_oid: base.into(),
        head_oid: head.into(),
        state: ChangeStateKind::Open,
        draft: false,
        author: alice(),
        claim_issue: String::new(),
        touched_paths: Vec::new(),
        deleted_paths: Vec::new(),
        blast_modules: Vec::new(),
        core_paths: Vec::new(),
        hotspot_hits: Vec::new(),
        protected_hits: Vec::new(),
        mergeability: Mergeability {
            kind: MergeabilityKind::Unchecked,
            base_oid: String::new(),
            head_oid: String::new(),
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
        updated_at: Timestamp::default(),
    }
}

fn mk_comment(change_number: i64, body: &str, path: &str, line: Option<u32>) -> PullComment {
    PullComment {
        id: String::new(),
        change_number,
        author: alice(),
        body: body.into(),
        path: path.into(),
        line,
        commit_id: String::new(),
        created_at: Timestamp::default(),
        updated_at: Timestamp::default(),
    }
}

fn mk_artifact(seed: u64, filename: &str) -> ArtifactMeta {
    ArtifactMeta {
        digest: format!("{seed:064x}"),
        filename: filename.into(),
        content_type: "text/plain".into(),
        size_bytes: 12,
        change_number: 2,
        created_at: Timestamp::now_utc(),
    }
}

#[test]
fn generalized_wal_replays_all_ops_legacy_lines_stale_gen_and_compacts_at_256() {
    let dir = temp_dir("wal-replay");
    let jp = dir.join("cp-state/o/genwal.changes.jsonl");
    let head = "a".repeat(40);
    let base = "b".repeat(40);
    let holder = alice();

    let (att_id, lease_keep_id, lease_drop_id, renewed_exp);
    {
        let store = Store::open(&dir).unwrap();
        store
            .create_repo(RepoConfig::new("o", "genwal", None))
            .unwrap();

        // Pre-seed a legacy pre-v1 ChangeWalEntry line (no `v`/`op` fields) alongside
        // a stale-generation v1 RepoWalRecord.
        let mut legacy = blank_change("legacy-line", &head, &base);
        legacy.number = 1;
        legacy.change_id = "chg-1".into();
        let legacy_line = format!(
            "{{\"gen\":1,\"next_change_number\":2,\"change\":{}}}\n",
            serde_json::to_string(&legacy).unwrap()
        );
        let stale_line = format!(
            "{{\"v\":1,\"gen\":999,\"op\":\"add_artifact\",\"artifact\":{}}}\n",
            serde_json::to_string(&mk_artifact(999, "stale.bin")).unwrap()
        );
        fs::write(&jp, format!("{legacy_line}{stale_line}")).unwrap();
        drop(store);

        let store = Store::open(&dir).unwrap();
        assert_eq!(
            store.get_change("o", "genwal", 1).unwrap().title,
            "legacy-line"
        );

        // Exercise all 11 RepoWalOp variants live (11 WAL ops + 1 replayed legacy op = 12).
        let c2 = store
            .upsert_change("o", "genwal", blank_change("v1-change", &head, &base))
            .unwrap();
        assert_eq!(c2.number, 2);

        let mk_lease = |scope_kind, scope_value: &str| Lease {
            id: String::new(),
            scope_kind,
            scope_value: scope_value.into(),
            holder: holder.clone(),
            acquired_at: Timestamp::now_utc(),
            expires_at: Timestamp::now_utc(),
        };
        let l1 = store
            .claim_lease(
                "o",
                "genwal",
                mk_lease(LeaseScopeKind::Issue, "10"),
                Duration::from_secs(600),
            )
            .unwrap();
        // Same-holder claim renews via ClaimLease op as well.
        let l1_again = store
            .claim_lease(
                "o",
                "genwal",
                mk_lease(LeaseScopeKind::Issue, "10"),
                Duration::from_secs(900),
            )
            .unwrap();
        assert_eq!(l1.id, l1_again.id);
        lease_keep_id = l1.id;

        renewed_exp = store
            .renew_lease("o", "genwal", &lease_keep_id, &holder, 3600)
            .unwrap()
            .expires_at;

        lease_drop_id = store
            .claim_lease(
                "o",
                "genwal",
                mk_lease(LeaseScopeKind::PathPrefix, "src/drop"),
                Duration::from_secs(600),
            )
            .unwrap()
            .id;
        store
            .release_lease_with_auth(
                "o",
                "genwal",
                &lease_drop_id,
                LeaseReleaseAuth::Unchecked {},
            )
            .unwrap();

        att_id = store
            .add_attestation(
                "o",
                "genwal",
                Attestation {
                    id: String::new(),
                    check_id: "ci".into(),
                    base_oid: base.clone(),
                    head_oid: head.clone(),
                    policy_hash: "ph".into(),
                    verdict: AttestationVerdictKind::Pending,
                    base_also_failed: false,
                    duration_ms: 0,
                    summary: "running".into(),
                    artifact_digest: String::new(),
                    created_by: "alice".into(),
                    recorded_at: Timestamp::now_utc(),
                },
            )
            .unwrap()
            .id;
        store
            .update_attestation_checked(
                "o",
                "genwal",
                &att_id,
                Some(&head),
                AttestationPatch {
                    verdict: Some(AttestationVerdictKind::Pass),
                    summary: Some("green".into()),
                    duration_ms: Some(42),
                    ..AttestationPatch::default()
                },
                |_| Ok(()),
            )
            .unwrap();

        store
            .add_review(
                "o",
                "genwal",
                2,
                PullReview {
                    id: String::new(),
                    change_number: 2,
                    commit_id: String::new(),
                    author: holder.clone(),
                    state: ReviewStateKind::Approved,
                    body: "lgtm".into(),
                    submitted_at: Timestamp::default(),
                },
            )
            .unwrap();
        store
            .add_comment(
                "o",
                "genwal",
                2,
                mk_comment(2, "nice", "src/lib.rs", Some(10)),
            )
            .unwrap();
        store
            .add_artifact("o", "genwal", mk_artifact(7, "report.txt"))
            .unwrap();
        let future_exp = Timestamp::from_unix_seconds(Timestamp::now_utc().unix_seconds() + 3600);
        store
            .add_approval(ProtectedApproval {
                id: "appr-1".into(),
                owner: "o".into(),
                name: "genwal".into(),
                ref_name: "refs/heads/main".into(),
                head_oid: head.clone(),
                issued_by: holder.clone(),
                reason: "hotfix".into(),
                token_sha256: format!("{:064x}", 11),
                created_at: Timestamp::now_utc(),
                expires_at: future_exp,
                consumed: false,
            })
            .unwrap();
        store
            .record_spawn_task_bundle_epoch("o", "genwal", "task-alpha", 5, "deadbeef")
            .unwrap();
        assert!(jp.is_file(), "WAL ops must append without full snapshot");

        // Append a crash-truncated trailing partial v1 line (no trailing newline).
        let mut raw = fs::read(&jp).unwrap();
        raw.extend_from_slice(br#"{"v":1,"gen":1,"op":"add_comment","comment":{"trunc"#);
        fs::write(&jp, raw).unwrap();
    }

    // Restart: every op + legacy line must replay, stale gen & truncated tail skipped.
    let reopened = Store::open(&dir).unwrap();
    assert_eq!(reopened.list_changes("o", "genwal", None).unwrap().len(), 2);
    assert_eq!(
        reopened.get_change("o", "genwal", 1).unwrap().title,
        "legacy-line"
    );
    assert_eq!(
        reopened.get_change("o", "genwal", 2).unwrap().title,
        "v1-change"
    );
    let leases = reopened.list_leases("o", "genwal").unwrap();
    assert_eq!(leases.len(), 1);
    assert_eq!(leases[0].id, lease_keep_id);
    assert_eq!(
        leases[0].expires_at.to_rfc3339_nano_utc(),
        renewed_exp.to_rfc3339_nano_utc()
    );
    assert!(reopened.get_lease("o", "genwal", &lease_drop_id).is_err());

    let atts = reopened
        .list_attestations("o", "genwal", &head, &base)
        .unwrap();
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0].id, att_id);
    assert_eq!(atts[0].verdict, AttestationVerdictKind::Pass);
    assert_eq!(atts[0].summary, "green");
    assert_eq!(atts[0].duration_ms, 42);
    assert_eq!(reopened.list_reviews("o", "genwal", 2).unwrap().len(), 1);
    assert_eq!(
        reopened
            .list_comments("o", "genwal", 2, None)
            .unwrap()
            .len(),
        1
    );
    let arts = reopened.list_artifacts("o", "genwal").unwrap();
    assert_eq!(arts.len(), 1, "stale-gen artifact must be ignored");
    assert_eq!(arts[0].filename, "report.txt");
    assert_eq!(reopened.list_approvals("o", "genwal").len(), 1);
    assert_eq!(
        reopened
            .spawn_task_bundle_fencing("o", "genwal", "task-alpha")
            .unwrap(),
        (5, "deadbeef".to_string())
    );

    // 1 legacy + 13 v1 live ops (1 change + 3 claim + 1 renew + 1 release + 2 att +
    // 1 review + 1 comment + 1 artifact + 1 approval + 1 spawn epoch) = 14 replayed;
    // 242 more non-change WAL ops hit 256 -> automatic snapshot compaction.
    let remaining = 256 - 14;
    for i in 0..remaining {
        if i + 1 < remaining {
            assert!(jp.is_file(), "WAL must stay active before op 256 (i={i})");
        }
        reopened
            .add_comment("o", "genwal", 2, mk_comment(2, &format!("c-{i}"), "", None))
            .unwrap();
    }
    assert!(
        !jp.exists(),
        "WAL must be deleted on automatic compaction at 256 ops"
    );
    drop(reopened);

    let reopened2 = Store::open(&dir).unwrap();
    assert_eq!(
        reopened2
            .list_comments("o", "genwal", 2, None)
            .unwrap()
            .len(),
        1 + remaining
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wal_rejects_unsupported_version_and_unknown_op_closed() {
    for bad_line in [
        "{\"v\":99,\"gen\":1,\"op\":\"release_lease\",\"lease_id\":\"x\"}\n",
        "{\"v\":1,\"gen\":1,\"op\":\"unknown_future_op\"}\n",
        "{\"v\":1,\"gen\":1,\"op\":\"bogus\",\"next_change_number\":2,\"change\":{}}\n",
    ] {
        let dir = temp_dir("wal-bad");
        Store::open(&dir)
            .unwrap()
            .create_repo(RepoConfig::new("o", "bad", None))
            .unwrap();
        fs::write(dir.join("cp-state/o/bad.changes.jsonl"), bad_line).unwrap();
        assert!(
            matches!(Store::open(&dir), Err(CpError::Corrupt(_))),
            "expected Corrupt for {bad_line}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(unix)]
#[test]
fn wal_persist_failure_leaves_ram_and_sse_untouched() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir("wal-ro");
    let store = Store::open(&dir).unwrap();
    store.create_repo(RepoConfig::new("o", "ro", None)).unwrap();
    let head = "c".repeat(40);
    let c = store
        .upsert_change("o", "ro", blank_change("c1", &head, &head))
        .unwrap();
    let jp = dir.join("cp-state/o/ro.changes.jsonl");
    assert!(jp.is_file());

    let (rx, sub) = store.subscribe("o", "ro");
    fs::set_permissions(&jp, fs::Permissions::from_mode(0o400)).unwrap();
    let res = store.add_comment("o", "ro", c.number, mk_comment(c.number, "fail", "", None));
    fs::set_permissions(&jp, fs::Permissions::from_mode(0o600)).unwrap();
    if res.is_err() {
        assert!(
            store
                .list_comments("o", "ro", c.number, None)
                .unwrap()
                .is_empty(),
            "failed WAL append must not mutate RAM"
        );
        assert!(
            rx.try_recv().is_err(),
            "failed WAL append must not publish SSE events"
        );
    }
    store.unsubscribe("o", "ro", sub);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn shadow_sync_batch_and_finalize_use_o1_wal_and_replay_equivalently() {
    let dir = temp_dir("wal-shadow");
    let store = Store::open(&dir).unwrap();
    let cfg = RepoConfig::new("o", "shadow", None);
    store.create_repo(cfg.clone()).unwrap();
    let base = "a".repeat(40);
    let head = "b".repeat(40);

    let ts = Timestamp::utc(2026, 12, 29, 10, 0, 0, 0);
    // Seed an open PR with a matching issue lease plus a second PR to evict.
    let mut pr10 = blank_change("PR 10", &head, &base);
    pr10.number = 10;
    pr10.change_id = "gh-pr-10".into();
    pr10.claim_issue = "10".into();
    pr10.updated_at = ts.clone();
    let mut pr11 = blank_change("PR 11", &head, &base);
    pr11.number = 11;
    pr11.change_id = "gh-pr-11".into();
    pr11.updated_at = ts.clone();
    let mut pr12 = blank_change("PR 12", &head, &base);
    pr12.number = 12;
    pr12.change_id = "gh-pr-12".into();
    pr12.updated_at = ts;
    store
        .sync_changes_batch_github("o", "shadow", vec![pr10.clone(), pr11, pr12], None, None)
        .unwrap();

    let lease = store
        .claim_lease(
            "o",
            "shadow",
            Lease {
                id: String::new(),
                scope_kind: LeaseScopeKind::Issue,
                scope_value: "10".into(),
                holder: alice(),
                acquired_at: Timestamp::default(),
                expires_at: Timestamp::default(),
            },
            Duration::from_secs(3600),
        )
        .unwrap();

    let sp = dir.join("cp-state/o/shadow.json");
    let jp = dir.join("cp-state/o/shadow.changes.jsonl");
    let snapshot_before = fs::read(&sp).unwrap();
    let wal_before_noop = fs::metadata(&jp).unwrap().len();

    // No-op batch must write zero additional WAL bytes.
    store
        .sync_changes_batch_github("o", "shadow", vec![pr10.clone()], None, None)
        .unwrap();
    assert_eq!(fs::metadata(&jp).unwrap().len(), wal_before_noop);

    // Close PR #10 (must release its lease), evict PR #11, keep PR #12 open.
    let close_set: HashSet<i64> = [10].into_iter().collect();
    let evict_set: HashSet<i64> = [11].into_iter().collect();
    store
        .sync_changes_batch_github(
            "o",
            "shadow",
            Vec::new(),
            Some(&close_set),
            Some(&evict_set),
        )
        .unwrap();
    assert!(
        store
            .list_leases("o", "shadow")
            .unwrap()
            .iter()
            .all(|l| l.id != lease.id),
        "closing PR #10 via WAL batch must release its lease"
    );

    // Check github_sync_view returns only open/matching gh-pr-* records.
    let open_nums: HashSet<i64> = [10, 12].into_iter().collect();
    let view = store.github_sync_view("o", "shadow", &open_nums).unwrap();
    assert!(view.existing_by_change_id.contains_key("gh-pr-10"));
    assert!(view.existing_by_change_id.contains_key("gh-pr-12"));
    assert!(!view.existing_by_num.contains_key(&10));
    assert!(view.existing_by_num.contains_key(&12));
    assert!(view.occupied_numbers.contains(&10));
    assert!(view.occupied_numbers.contains(&12));

    // Finalize shadow sync + pending metric via WAL without full snapshot rewrite.
    store
        .bump_metrics_deferred("o", "shadow", |m| m.git_fetches += 3)
        .unwrap();
    let mut status = ShadowStatus::empty_for(&cfg);
    status.base_oid = base.clone();
    status.open_pr_count = 1;
    let snap = ShadowSnapshot {
        synced_at: Timestamp::now_utc(),
        base_oid: base.clone(),
        open_pr_count: 1,
        conflict_pr_count: 0,
        overlap_pair_count: 0,
        hotspot_contention: 0,
        train_clean_count: 1,
        train_blocked_count: 0,
        repo_disk_bytes: 2048,
        hidden_ref_count: 2,
        pruned_pr_refs: 1,
        etag_hit: true,
        sync_duration_ms: 42,
        alerted_prs: vec![12],
    };
    let mut alerts = BTreeMap::new();
    alerts.insert(12, vec!["hotspot:core".to_string()]);
    store
        .finalize_shadow_sync("o", "shadow", status.clone(), snap, &alerts, &evict_set)
        .unwrap();

    // Update shadow via WAL (error tick path).
    let mut err_status = status.clone();
    err_status.last_error = "transient timeout".into();
    store.update_shadow("o", "shadow", err_status).unwrap();

    // Snapshot file must remain untouched (all ops stayed in O(1) WAL).
    assert_eq!(fs::read(&sp).unwrap(), snapshot_before);
    assert!(jp.is_file());

    // Reopen and verify exact crash-replay equivalence.
    let reopened = Store::open(&dir).unwrap();
    let changes = reopened.list_changes("o", "shadow", None).unwrap();
    assert_eq!(changes.len(), 2);
    assert_eq!(
        reopened.get_change("o", "shadow", 10).unwrap().state,
        ChangeStateKind::Closed
    );
    assert!(reopened.get_change("o", "shadow", 11).is_err());
    assert_eq!(
        reopened.get_change("o", "shadow", 12).unwrap().state,
        ChangeStateKind::Open
    );
    assert!(reopened.list_leases("o", "shadow").unwrap().is_empty());
    assert_eq!(
        reopened
            .stored_shadow("o", "shadow")
            .unwrap()
            .unwrap()
            .last_error,
        "transient timeout"
    );
    let rep = reopened.get_shadow_report("o", "shadow").unwrap();
    assert_eq!(rep.samples_count, 1);
    let metrics = reopened.metrics_rows();
    assert_eq!(metrics[0].snapshot.counters.shadow_sync_ok, 1);
    assert_eq!(metrics[0].snapshot.counters.git_fetches, 3);
    let _ = fs::remove_dir_all(&dir);
}
