//! Regression tests for the round-3 protocol model P0 findings:
//! 1. PeerOnly fast-forward must CAS with the observed old OID (zero OID),
//!    and a CAS conflict must re-probe/reconcile instead of overwriting.
//! 2. A failed staging-ref cleanup must keep `staged_oid` for retry.
//! 3. Terminal changes (`Merged` / `Closed`) can never transition again.
//! 4. `proc-receive` must roll back a `Queued` change when `update_ref` fails.

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use graft_cp::controlplane::{
    PeerAutoHealPolicy, parse_peer_auto_heal_policy, run_peer_reconcile_pass_with_policy,
    zero_change,
};
use graft_cp::error::CpError;
use graft_cp::timex;
use graft_cp::{ControlPlane, Store};

use graft_core::model::{
    ChangeStateKind, PeerRelation, PeerStatus, PeerSyncState, Principal, PrincipalKind, RepoConfig,
    RepoModeKind, Role,
};
use graft_core::wire::{HookRefUpdate, HookRequest, PeerProbeResponse};

use common::MockDp;

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

struct Harness {
    dir: PathBuf,
    cp: Arc<ControlPlane>,
    dp: Arc<MockDp>,
}

impl Harness {
    fn new(label: &str) -> Self {
        let mut dir = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!(
            "graft-cp-invariants-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir).unwrap());
        let dp = MockDp::new();
        let cp = Arc::new(ControlPlane::new(store, dp.clone(), "", "control-plane"));
        Self { dir, cp, dp }
    }

    fn create_repo(&self, name: &str, primary_with_upstream: bool) {
        let upstream = primary_with_upstream.then(|| "https://github.com/o/r.git".to_string());
        let mut cfg = RepoConfig::new("o", name, upstream);
        cfg.mode = RepoModeKind::Primary;
        self.cp.store.create_repo(cfg).unwrap();
    }
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn peer_only_fast_forward_uses_zero_oid_cas() {
    let h = Harness::new("peer-only-cas");
    h.create_repo("r", true);
    let peer_oid = "d".repeat(40);
    h.dp.probe_responses
        .lock()
        .unwrap()
        .push_back(PeerProbeResponse {
            local_oid: String::new(),
            peer_oid: peer_oid.clone(),
            relation: PeerRelation::PeerOnly {},
        });

    let st = h.cp.reconcile_peer("o", "r").unwrap();
    assert_eq!(st.state, PeerSyncState::Synced {});

    let reqs = h.dp.update_ref_requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 1, "{reqs:?}");
    assert_eq!(reqs[0].r#ref, "refs/heads/main");
    assert_eq!(reqs[0].new_oid, peer_oid);
    assert_eq!(
        reqs[0].expected_old_oid, ZERO_OID,
        "PeerOnly must CAS against the observed absent ref (zero OID), got {:?}",
        reqs[0].expected_old_oid
    );
}

#[test]
fn peer_fast_forward_cas_conflict_reprobes_and_reconciles() {
    let h = Harness::new("peer-cas-retry");
    h.create_repo("r", true);
    let p1 = "d".repeat(40);
    let l2 = "e".repeat(40);
    let p2 = "f".repeat(40);
    {
        let mut q = h.dp.probe_responses.lock().unwrap();
        q.push_back(PeerProbeResponse {
            local_oid: String::new(),
            peer_oid: p1,
            relation: PeerRelation::PeerOnly {},
        });
        q.push_back(PeerProbeResponse {
            local_oid: l2.clone(),
            peer_oid: p2.clone(),
            relation: PeerRelation::PeerAhead {},
        });
    }
    *h.dp.update_ref_failures.lock().unwrap() = 1;

    let st = h.cp.reconcile_peer("o", "r").unwrap();
    assert_eq!(
        st.state,
        PeerSyncState::Synced {},
        "CAS conflict must re-probe and reconcile: {st:?}"
    );
    assert_eq!(st.local_oid, p2);

    let reqs = h.dp.update_ref_requests.lock().unwrap().clone();
    assert_eq!(reqs.len(), 2, "expected retry after CAS conflict: {reqs:?}");
    assert_eq!(reqs[0].expected_old_oid, ZERO_OID);
    assert_eq!(reqs[1].expected_old_oid, l2);
    assert_eq!(reqs[1].new_oid, p2);
    let calls = h.dp.calls.lock().unwrap().clone();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.as_str() == "probe_peer_ref")
            .count(),
        2,
        "calls: {calls:?}"
    );
}

#[test]
fn staging_cleanup_failure_retains_staged_oid_for_retry() {
    let h = Harness::new("staging-retain");
    h.create_repo("r", true);
    let staged = "a".repeat(40);
    let staged_at = timex::now();
    let status = PeerStatus {
        repo: "o/r".into(),
        peer_url: "https://github.com/o/r.git".into(),
        branch: "main".into(),
        state: PeerSyncState::PendingPush {},
        staged_oid: staged.clone(),
        staged_at: Some(staged_at.clone()),
        ..PeerStatus::default()
    };
    h.cp.store.update_peer_status("o", "r", status).unwrap();
    *h.dp.fail_staging_delete.lock().unwrap() = true;

    let st = h.cp.reconcile_peer("o", "r").unwrap();
    assert_eq!(
        st.staged_oid, staged,
        "failed staging cleanup must retain staged_oid for retry: {st:?}"
    );
    assert_eq!(st.staged_at, Some(staged_at.clone()));
    let stored = h.cp.store.get_peer_status("o", "r").unwrap().unwrap();
    assert_eq!(stored.staged_oid, staged);

    // Once cleanup succeeds on a later pass, staged_oid is cleared.
    *h.dp.fail_staging_delete.lock().unwrap() = false;
    let st2 = h.cp.reconcile_peer("o", "r").unwrap();
    assert!(st2.staged_oid.is_empty(), "staged_oid must clear: {st2:?}");
    assert!(st2.staged_at.is_none());
}

#[test]
fn terminal_changes_reject_state_transitions() {
    let h = Harness::new("terminal-store");
    h.create_repo("r", false);
    let store = &h.cp.store;

    let mut open = zero_change();
    open.change_id = "terminal-a".into();
    open.title = "a".into();
    open.source_ref = "refs/heads/a".into();
    open.target_branch = "main".into();
    open.head_oid = "1".repeat(40);
    let saved = store.upsert_change("o", "r", open).unwrap();
    let mut merged = saved.clone();
    merged.state = ChangeStateKind::Merged;
    let merged = store.upsert_change("o", "r", merged).unwrap();
    assert_eq!(merged.state, ChangeStateKind::Merged);

    // Merged is absorbing: every outbound transition (Queued/Open/Closed) fails.
    for target in [
        ChangeStateKind::Queued,
        ChangeStateKind::Open,
        ChangeStateKind::Closed,
    ] {
        let mut attempt = merged.clone();
        attempt.state = target;
        let err = store
            .upsert_change("o", "r", attempt)
            .expect_err("Merged must absorb every state transition");
        assert!(
            matches!(err, CpError::Invalid(_)),
            "Merged -> {target:?}: unexpected error: {err}"
        );
        assert_eq!(
            store.get_change("o", "r", merged.number).unwrap().state,
            ChangeStateKind::Merged
        );
    }

    // Closed rejects direct jumps to Merged / Queued.
    let mut open2 = zero_change();
    open2.change_id = "terminal-b".into();
    open2.title = "b".into();
    open2.source_ref = "refs/heads/b".into();
    open2.target_branch = "main".into();
    open2.head_oid = "2".repeat(40);
    let saved2 = store.upsert_change("o", "r", open2).unwrap();
    let mut closed = saved2.clone();
    closed.state = ChangeStateKind::Closed;
    let closed = store.upsert_change("o", "r", closed).unwrap();
    for target in [ChangeStateKind::Merged, ChangeStateKind::Queued] {
        let mut attempt = closed.clone();
        attempt.state = target;
        let err = store
            .upsert_change("o", "r", attempt)
            .expect_err("Closed may not jump directly to Merged/Queued");
        assert!(
            matches!(err, CpError::Invalid(_)),
            "Closed -> {target:?}: unexpected error: {err}"
        );
        assert_eq!(
            store.get_change("o", "r", closed.number).unwrap().state,
            ChangeStateKind::Closed
        );
    }

    // The batched shadow-sync upsert path enforces the same guard.
    let mut batch_resurrect = closed.clone();
    batch_resurrect.state = ChangeStateKind::Merged;
    let batch_err = store
        .sync_changes_batch("o", "r", vec![batch_resurrect], None, None)
        .expect_err("batch sync must reject Closed -> Merged");
    assert!(
        matches!(batch_err, CpError::Invalid(_)),
        "unexpected error: {batch_err}"
    );
    assert_eq!(
        store.get_change("o", "r", closed.number).unwrap().state,
        ChangeStateKind::Closed
    );

    // Control-plane land must also refuse a Closed change without touching DP.
    let err =
        h.cp.land_change("o", "r", closed.number, "actor")
            .expect_err("land on Closed change must be rejected");
    assert!(
        matches!(err, CpError::Invalid(_)),
        "unexpected error: {err}"
    );
    assert_eq!(
        store.get_change("o", "r", closed.number).unwrap().state,
        ChangeStateKind::Closed
    );
    assert!(
        !h.dp.calls.lock().unwrap().iter().any(|c| c == "land"),
        "Closed change must not reach DP land"
    );

    // Closed -> Open is the one legal reopen, and the reopened change can land.
    let mut reopened = closed.clone();
    reopened.state = ChangeStateKind::Open;
    let reopened = store
        .upsert_change("o", "r", reopened)
        .expect("Closed -> Open explicit reopen must be allowed");
    assert_eq!(reopened.state, ChangeStateKind::Open);
    assert_eq!(
        store.get_change("o", "r", closed.number).unwrap().state,
        ChangeStateKind::Open
    );
    let landed = h.cp.land_change("o", "r", closed.number, "actor").unwrap();
    assert_eq!(landed.state, ChangeStateKind::Merged);
}

#[test]
fn proc_receive_rolls_back_queued_change_when_update_ref_fails() {
    let h = Harness::new("proc-receive-rollback");
    h.create_repo("r", false);
    *h.dp.update_ref_failures.lock().unwrap() = 1;

    let head = "9".repeat(40);
    let req = HookRequest {
        kind: "proc-receive".into(),
        repo: "o/r".into(),
        actor: "alice".into(),
        updates: vec![HookRefUpdate {
            old_oid: ZERO_OID.into(),
            new_oid: head,
            ref_name: "refs/for/main".into(),
        }],
        push_options: Vec::new(),
        git_env: Vec::new(),
        principal: None,
    };
    let resp = h.cp.handle_hook(req).unwrap();
    assert_eq!(resp.results.len(), 1);
    assert!(
        !resp.results[0].ok,
        "update_ref failure must reject: {resp:?}"
    );
    let changes = h.cp.store.list_changes("o", "r", None).unwrap();
    assert!(
        changes.is_empty(),
        "failed update_ref must not leave an orphan Queued change: {changes:?}"
    );
    let rows = h.cp.store.metrics_rows();
    assert_eq!(
        rows[0].snapshot.counters.changes_queued, 0,
        "rejected update must not count queued changes"
    );
}

#[test]
fn proc_receive_rollback_restores_existing_change_state() {
    let h = Harness::new("proc-receive-restore");
    h.create_repo("r", false);
    let mut existing = zero_change();
    existing.change_id = "reuse-me".into();
    existing.title = "previous title".into();
    existing.source_ref = "refs/heads/previous".into();
    existing.target_branch = "main".into();
    existing.head_oid = "3".repeat(40);
    existing.state = ChangeStateKind::Open;
    let saved = h.cp.store.upsert_change("o", "r", existing).unwrap();
    *h.dp.update_ref_failures.lock().unwrap() = 1;

    let req = HookRequest {
        kind: "proc-receive".into(),
        repo: "o/r".into(),
        actor: "alice".into(),
        updates: vec![HookRefUpdate {
            old_oid: ZERO_OID.into(),
            new_oid: "4".repeat(40),
            ref_name: "refs/for/main".into(),
        }],
        push_options: vec!["change-id=reuse-me".into()],
        git_env: Vec::new(),
        principal: None,
    };
    let resp = h.cp.handle_hook(req).unwrap();
    assert!(!resp.results[0].ok, "{resp:?}");
    let after = h.cp.store.get_change("o", "r", saved.number).unwrap();
    assert_eq!(
        after.state,
        ChangeStateKind::Open,
        "failed update_ref must restore the pre-queued state: {after:?}"
    );
    assert_eq!(after.source_ref, "refs/heads/previous");
    assert_eq!(after.head_oid, "3".repeat(40));
}

#[test]
fn proc_receive_cannot_implicitly_resurrect_closed_change() {
    let h = Harness::new("proc-receive-closed");
    h.create_repo("r", false);
    let mut existing = zero_change();
    existing.change_id = "closed-cid".into();
    existing.title = "already closed".into();
    existing.source_ref = "refs/heads/old".into();
    existing.target_branch = "main".into();
    existing.head_oid = "5".repeat(40);
    existing.state = ChangeStateKind::Closed;
    let saved = h.cp.store.upsert_change("o", "r", existing).unwrap();

    let req = HookRequest {
        kind: "proc-receive".into(),
        repo: "o/r".into(),
        actor: "alice".into(),
        updates: vec![HookRefUpdate {
            old_oid: ZERO_OID.into(),
            new_oid: "6".repeat(40),
            ref_name: "refs/for/main".into(),
        }],
        push_options: vec!["change-id=closed-cid".into()],
        git_env: Vec::new(),
        principal: None,
    };
    let resp = h.cp.handle_hook(req).unwrap();
    assert!(
        !resp.results[0].ok,
        "proc-receive must not re-queue a Closed change: {resp:?}"
    );
    assert!(
        h.dp.update_ref_requests.lock().unwrap().is_empty(),
        "rejected Closed resurrection must not apply a virtual ref"
    );
    let after = h.cp.store.get_change("o", "r", saved.number).unwrap();
    assert_eq!(after.state, ChangeStateKind::Closed);
    assert_eq!(after.head_oid, "5".repeat(40));
}

fn hook_principal(login: &str, role: Role) -> Principal {
    Principal {
        kind: PrincipalKind::Human,
        login: login.to_string(),
        role: Some(role),
        ..graft_cp::controlplane::zero_principal()
    }
}

fn pre_receive_req(updates: Vec<HookRefUpdate>, principal: Principal) -> HookRequest {
    HookRequest {
        kind: "pre-receive".into(),
        repo: "o/r".into(),
        actor: principal.login.clone(),
        updates,
        push_options: Vec::new(),
        git_env: Vec::new(),
        principal: Some(principal),
    }
}

#[test]
fn pre_receive_rejects_reserved_namespaces_and_default_branch_destruction_for_write() {
    let h = Harness::new("pre-receive-reserved");
    h.create_repo("r", false);
    let writer = hook_principal("writer", Role::Write);
    let maint = hook_principal("maint", Role::Maintainer);

    // Reserved/internal namespaces are rejected for create and delete alike.
    for reserved in [
        "refs/graft/cob/quorum_cert/term-1",
        "refs/changes/1/head",
        "refs/pull/1/head",
        "refs/notes/commits",
    ] {
        for (old_oid, new_oid) in [
            (ZERO_OID.to_string(), "a".repeat(40)),
            ("a".repeat(40), ZERO_OID.to_string()),
        ] {
            let resp =
                h.cp.handle_hook(pre_receive_req(
                    vec![HookRefUpdate {
                        old_oid: old_oid.clone(),
                        new_oid,
                        ref_name: reserved.to_string(),
                    }],
                    writer.clone(),
                ))
                .unwrap();
            assert!(
                !resp.allowed,
                "reserved ref {reserved} must reject: {resp:?}"
            );
            assert!(
                resp.messages.iter().any(|m| m.contains("REJECT")),
                "missing REJECT message for {reserved}: {resp:?}"
            );
        }
    }

    // Write cannot delete the default branch.
    let del =
        h.cp.handle_hook(pre_receive_req(
            vec![HookRefUpdate {
                old_oid: "b".repeat(40),
                new_oid: ZERO_OID.into(),
                ref_name: "refs/heads/main".into(),
            }],
            writer.clone(),
        ))
        .unwrap();
    assert!(!del.allowed, "Write delete main must be rejected: {del:?}");
    assert!(
        del.messages.iter().any(|m| m.contains("maintainer")),
        "delete main message must mention maintainer: {del:?}"
    );

    // Write cannot force-update the default branch (non-ancestor old OID).
    let forced =
        h.cp.handle_hook(pre_receive_req(
            vec![HookRefUpdate {
                old_oid: "c".repeat(40),
                new_oid: "d".repeat(40),
                ref_name: "refs/heads/main".into(),
            }],
            writer.clone(),
        ))
        .unwrap();
    assert!(
        !forced.allowed,
        "Write force-update main must be rejected: {forced:?}"
    );
    assert!(
        forced.messages.iter().any(|m| m.contains("force-updating")),
        "force message missing: {forced:?}"
    );

    // Fast-forward update to main by Write remains allowed (MockDp base is b*40).
    let ff =
        h.cp.handle_hook(pre_receive_req(
            vec![HookRefUpdate {
                old_oid: "b".repeat(40),
                new_oid: "d".repeat(40),
                ref_name: "refs/heads/main".into(),
            }],
            writer,
        ))
        .unwrap();
    assert!(
        ff.allowed,
        "Write fast-forward of main must stay allowed: {ff:?}"
    );

    // Maintainer+ may delete the default branch (role gate satisfies policy).
    let maint_del =
        h.cp.handle_hook(pre_receive_req(
            vec![HookRefUpdate {
                old_oid: "b".repeat(40),
                new_oid: ZERO_OID.into(),
                ref_name: "refs/heads/main".into(),
            }],
            maint,
        ))
        .unwrap();
    assert!(maint_del.allowed, "Maintainer delete main: {maint_del:?}");
}

#[test]
fn parse_peer_auto_heal_policy_is_fail_closed() {
    for raw in [
        None,
        Some(""),
        Some("   "),
        Some("0"),
        Some("false"),
        Some("FALSE"),
        Some("no"),
        Some("off"),
        Some("invalid"),
        Some("2"),
    ] {
        assert_eq!(
            parse_peer_auto_heal_policy(raw),
            PeerAutoHealPolicy::Disabled {},
            "raw={raw:?} must fail closed"
        );
    }
    for raw in ["1", "true", "TRUE", "True", "yes", "YES", "Yes", "on", "ON"] {
        assert_eq!(
            parse_peer_auto_heal_policy(Some(raw)),
            PeerAutoHealPolicy::Enabled {},
            "raw={raw:?} must enable auto-heal"
        );
    }
}

#[test]
fn peer_reconcile_pass_disabled_policy_leaves_diverged_peer_untouched() {
    let h = Harness::new("autoheal-disabled");
    h.create_repo("r", true);
    let peer_oid = "d".repeat(40);
    h.dp.probe_responses
        .lock()
        .unwrap()
        .push_back(PeerProbeResponse {
            local_oid: "a".repeat(40),
            peer_oid: peer_oid.clone(),
            relation: PeerRelation::Diverged {
                merge_base: "b".repeat(40),
            },
        });

    let stop = AtomicBool::new(false);
    run_peer_reconcile_pass_with_policy(&h.cp, &stop, PeerAutoHealPolicy::Disabled {});

    let st = h.cp.store.get_peer_status("o", "r").unwrap().unwrap();
    assert_eq!(st.state, PeerSyncState::Diverged {});
    assert_eq!(st.last_diverged_peer_oid, peer_oid);
    let change =
        h.cp.store
            .get_change("o", "r", st.diverged_change_number)
            .unwrap();
    assert_eq!(
        change.state,
        ChangeStateKind::Open,
        "Disabled policy must leave the diverged change open"
    );
    let calls = h.dp.calls.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|c| c == "land"),
        "Disabled policy must not call land: {calls:?}"
    );
}

#[test]
fn peer_reconcile_pass_enabled_policy_heals_clean_diverged_peer() {
    let h = Harness::new("autoheal-enabled-clean");
    h.create_repo("r", true);
    let peer_oid = "d".repeat(40);
    h.dp.probe_responses
        .lock()
        .unwrap()
        .push_back(PeerProbeResponse {
            local_oid: "a".repeat(40),
            peer_oid: peer_oid.clone(),
            relation: PeerRelation::Diverged {
                merge_base: "b".repeat(40),
            },
        });

    let stop = AtomicBool::new(false);
    run_peer_reconcile_pass_with_policy(&h.cp, &stop, PeerAutoHealPolicy::Enabled {});

    let st = h.cp.store.get_peer_status("o", "r").unwrap().unwrap();
    assert_eq!(
        st.state,
        PeerSyncState::Synced {},
        "lossless auto-heal must converge a cleanly mergeable diverged peer: {st:?}"
    );
    let change = h.cp.store.get_change("o", "r", 1).unwrap();
    assert_eq!(
        change.change_id,
        format!("peer-diverged-{}", &peer_oid[..12])
    );
    assert_eq!(change.state, ChangeStateKind::Merged);
    let calls = h.dp.calls.lock().unwrap().clone();
    assert!(
        calls.iter().any(|c| c == "land"),
        "Enabled policy must land the clean diverged peer: {calls:?}"
    );
}

#[test]
fn peer_reconcile_pass_enabled_policy_stays_fail_closed_on_semantic_conflict() {
    let h = Harness::new("autoheal-enabled-conflict");
    h.create_repo("r", true);
    *h.dp.conflict.lock().unwrap() = true;
    h.dp.probe_responses
        .lock()
        .unwrap()
        .push_back(PeerProbeResponse {
            local_oid: "a".repeat(40),
            peer_oid: "d".repeat(40),
            relation: PeerRelation::Diverged {
                merge_base: "b".repeat(40),
            },
        });

    let stop = AtomicBool::new(false);
    run_peer_reconcile_pass_with_policy(&h.cp, &stop, PeerAutoHealPolicy::Enabled {});

    let st = h.cp.store.get_peer_status("o", "r").unwrap().unwrap();
    assert_eq!(
        st.state,
        PeerSyncState::Diverged {},
        "semantic conflict must stay diverged: {st:?}"
    );
    let change =
        h.cp.store
            .get_change("o", "r", st.diverged_change_number)
            .unwrap();
    assert_eq!(
        change.state,
        ChangeStateKind::Open,
        "conflicting diverged change must remain open for manual resolution"
    );
    let calls = h.dp.calls.lock().unwrap().clone();
    assert!(
        !calls.iter().any(|c| c == "land"),
        "semantic conflict must never call land: {calls:?}"
    );
    let main_ref_writes: Vec<_> =
        h.dp.update_ref_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.r#ref == "refs/heads/main")
            .cloned()
            .collect();
    assert!(
        main_ref_writes.is_empty(),
        "semantic conflict must not move refs/heads/main: {main_ref_writes:?}"
    );
}
