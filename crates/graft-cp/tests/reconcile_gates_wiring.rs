//! Parity between `graft-cp` live state-machine helpers and the Cairn-verified
//! `graft_core::reconcile_gates_verified` kernel.

mod common;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use common::MockDp;
use graft_core::model::{
    Attestation, AttestationVerdictKind, ChangeStateKind, MainDriftVerdict, PeerRelation,
    PeerStatus, PeerSyncState, RepoConfig, RepoModeKind, Timestamp, TrainBatchExecuteRequest,
    TrainBatchRequest,
};
use graft_core::reconcile_gates_verified::{
    GraftReconcileGatesAttestationDecision, GraftReconcileGatesDriftClass,
    GraftReconcileGatesFailureBucket, GraftReconcileGatesPeerRel,
    GraftReconcileGatesReconcileAction, GraftReconcileGatesRepoMode,
    GraftReconcileGatesSagaOutcome, GraftReconcileGatesScanOutcome,
    graft_reconcile_gates_decide_batch_execute, graft_reconcile_gates_decide_batch_saga_rollback,
    graft_reconcile_gates_decide_main_drift, graft_reconcile_gates_decide_peer_reconcile,
    graft_reconcile_gates_decide_peer_self_heal, graft_reconcile_gates_decide_tree_scan_outcome,
};
use graft_core::wire::LandMode;
use graft_cp::controlplane::{
    PEER_FAILURE_HIGH_THRESHOLD, PeerHealOutcome, attestation_gate_decision,
    cairn_batch_execute_verdict, cairn_batch_saga_outcome, cairn_peer_failure_bucket,
    cairn_peer_self_heal_action, main_drift_verdict_from, peer_reconcile_action, zero_change,
};
use graft_cp::error::CpError;
use graft_cp::{ControlPlane, Store};

fn att(check_id: &str, verdict: AttestationVerdictKind, base_also_failed: bool) -> Attestation {
    Attestation {
        id: format!("att-{check_id}"),
        check_id: check_id.to_string(),
        base_oid: "1".repeat(40),
        head_oid: "2".repeat(40),
        policy_hash: "p".repeat(64),
        verdict,
        base_also_failed,
        duration_ms: 10,
        summary: String::new(),
        artifact_digest: String::new(),
        created_by: "ci".to_string(),
        recorded_at: Timestamp::default(),
    }
}

#[test]
fn peer_reconcile_action_matches_verified_kernel_for_all_pairs() {
    let modes = [
        (RepoModeKind::Primary, GraftReconcileGatesRepoMode::Primary),
        (
            RepoModeKind::ShadowReadOnly,
            GraftReconcileGatesRepoMode::ShadowReadOnly,
        ),
        (
            RepoModeKind::ShadowWriteThrough,
            GraftReconcileGatesRepoMode::ShadowWriteThrough,
        ),
    ];
    let rels = [
        (
            PeerRelation::EmptyBoth {},
            GraftReconcileGatesPeerRel::EmptyBoth,
        ),
        (
            PeerRelation::LocalOnly {},
            GraftReconcileGatesPeerRel::LocalOnly,
        ),
        (
            PeerRelation::PeerOnly {},
            GraftReconcileGatesPeerRel::PeerOnly,
        ),
        (PeerRelation::Equal {}, GraftReconcileGatesPeerRel::Equal),
        (
            PeerRelation::LocalAhead {},
            GraftReconcileGatesPeerRel::LocalAhead,
        ),
        (
            PeerRelation::PeerAhead {},
            GraftReconcileGatesPeerRel::PeerAhead,
        ),
        (
            PeerRelation::Diverged {
                merge_base: "a".repeat(40),
            },
            GraftReconcileGatesPeerRel::Diverged,
        ),
    ];

    for (mode, cairn_mode) in modes {
        for (rel, cairn_rel) in &rels {
            let got = peer_reconcile_action(mode, rel);
            let want = graft_reconcile_gates_decide_peer_reconcile(cairn_mode, *cairn_rel);
            assert_eq!(got, want, "mode={mode:?} rel={rel:?}");
        }
    }

    assert_eq!(
        peer_reconcile_action(
            RepoModeKind::Primary,
            &PeerRelation::Diverged {
                merge_base: String::new(),
            }
        ),
        GraftReconcileGatesReconcileAction::MarkDiverged
    );
    assert_eq!(
        peer_reconcile_action(
            RepoModeKind::ShadowReadOnly,
            &PeerRelation::Diverged {
                merge_base: "b".repeat(40),
            }
        ),
        GraftReconcileGatesReconcileAction::RejectNonPrimary
    );
}

#[test]
fn main_drift_verdict_from_matches_verified_kernel_and_fails_closed() {
    for same_base in [false, true] {
        for prev_is_zero in [false, true] {
            for prev_is_ancestor in [false, true] {
                for paths_complete in [false, true] {
                    for overlap in [vec![], vec!["src/lib.rs".to_string()]] {
                        let got = main_drift_verdict_from(
                            same_base,
                            prev_is_zero,
                            prev_is_ancestor,
                            paths_complete,
                            overlap.clone(),
                            "reason",
                        );
                        let class = graft_reconcile_gates_decide_main_drift(
                            same_base,
                            prev_is_zero,
                            prev_is_ancestor,
                            paths_complete,
                            !overlap.is_empty(),
                        );
                        match (class, got) {
                            (
                                GraftReconcileGatesDriftClass::Unchanged,
                                MainDriftVerdict::Unchanged {},
                            )
                            | (
                                GraftReconcileGatesDriftClass::DisjointClean,
                                MainDriftVerdict::DisjointClean {},
                            ) => {}
                            (
                                GraftReconcileGatesDriftClass::Overlapping,
                                MainDriftVerdict::Overlapping { overlapping_paths },
                            ) => assert_eq!(overlapping_paths, overlap),
                            (
                                GraftReconcileGatesDriftClass::Unverifiable,
                                MainDriftVerdict::Unverifiable { reason },
                            ) => assert_eq!(reason, "reason"),
                            (c, v) => panic!("mismatch: class={c:?} verdict={v:?}"),
                        }
                    }
                }
            }
        }
    }

    // ZERO_OID and non-ancestor rewind must never report DisjointClean.
    assert!(matches!(
        main_drift_verdict_from(false, true, false, false, Vec::new(), "zero oid"),
        MainDriftVerdict::Unverifiable { .. }
    ));
    assert!(matches!(
        main_drift_verdict_from(false, false, false, true, Vec::new(), "rewound"),
        MainDriftVerdict::Unverifiable { .. }
    ));
}

#[test]
fn attestation_gate_decision_covers_all_boundaries() {
    let req = vec!["build".to_string(), "test".to_string()];

    // Required checks all pass.
    assert_eq!(
        attestation_gate_decision(
            &req,
            &[
                att("build", AttestationVerdictKind::Pass, false),
                att("test", AttestationVerdictKind::Pass, false),
            ],
        ),
        GraftReconcileGatesAttestationDecision::Pass
    );
    // Required check missing -> Hold (never Pass).
    assert_eq!(
        attestation_gate_decision(&req, &[att("build", AttestationVerdictKind::Pass, false)]),
        GraftReconcileGatesAttestationDecision::Hold
    );
    // Required check base_also_failed -> Hold (never Pass, never Evict).
    assert_eq!(
        attestation_gate_decision(
            &req,
            &[
                att("build", AttestationVerdictKind::Pass, false),
                att("test", AttestationVerdictKind::Fail, true),
            ],
        ),
        GraftReconcileGatesAttestationDecision::Hold
    );
    // Required check non-base failure -> Evict.
    assert_eq!(
        attestation_gate_decision(
            &req,
            &[
                att("build", AttestationVerdictKind::Pass, false),
                att("test", AttestationVerdictKind::Fail, false),
            ],
        ),
        GraftReconcileGatesAttestationDecision::Evict
    );
    // Non-required non-base failure when all required pass -> Pass.
    assert_eq!(
        attestation_gate_decision(
            &req,
            &[
                att("build", AttestationVerdictKind::Pass, false),
                att("test", AttestationVerdictKind::Pass, false),
                att("advisory", AttestationVerdictKind::Fail, false),
            ],
        ),
        GraftReconcileGatesAttestationDecision::Pass
    );

    // Without required checks.
    assert_eq!(
        attestation_gate_decision(&[], &[]),
        GraftReconcileGatesAttestationDecision::Hold
    );
    assert_eq!(
        attestation_gate_decision(&[], &[att("ci", AttestationVerdictKind::Pending, false)]),
        GraftReconcileGatesAttestationDecision::Hold
    );
    assert_eq!(
        attestation_gate_decision(&[], &[att("ci", AttestationVerdictKind::Pass, false)]),
        GraftReconcileGatesAttestationDecision::Pass
    );
    assert_eq!(
        attestation_gate_decision(
            &[],
            &[
                att("ci", AttestationVerdictKind::Pass, false),
                att("lint", AttestationVerdictKind::Fail, true),
            ],
        ),
        GraftReconcileGatesAttestationDecision::Hold
    );
    assert_eq!(
        attestation_gate_decision(
            &[],
            &[
                att("ci", AttestationVerdictKind::Pass, false),
                att("lint", AttestationVerdictKind::Fail, false),
            ],
        ),
        GraftReconcileGatesAttestationDecision::Evict
    );
}

#[test]
fn truncated_scan_kernel_is_always_fail_closed() {
    assert_eq!(
        graft_reconcile_gates_decide_tree_scan_outcome(true, false),
        GraftReconcileGatesScanOutcome::Truncated
    );
    assert_eq!(
        graft_reconcile_gates_decide_tree_scan_outcome(true, true),
        GraftReconcileGatesScanOutcome::Truncated
    );
    assert_eq!(
        graft_reconcile_gates_decide_tree_scan_outcome(false, true),
        GraftReconcileGatesScanOutcome::Findings
    );
    assert_eq!(
        graft_reconcile_gates_decide_tree_scan_outcome(false, false),
        GraftReconcileGatesScanOutcome::Clean
    );
}

struct WiringHarness {
    dir: PathBuf,
    cp: Arc<ControlPlane>,
    dp: Arc<MockDp>,
}

impl WiringHarness {
    fn new(label: &str) -> Self {
        let mut dir = std::env::temp_dir();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        dir.push(format!(
            "graft-cp-cairn-wire-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(Store::open(&dir).unwrap());
        let dp = MockDp::new();
        let cp = Arc::new(ControlPlane::new(store, dp.clone(), "", "control-plane"));
        Self { dir, cp, dp }
    }

    fn create_repo(
        &self,
        name: &str,
        mode: RepoModeKind,
        upstream: Option<&str>,
        required_checks: Vec<String>,
    ) {
        let mut cfg = RepoConfig::new("o", name, upstream.map(str::to_string));
        cfg.mode = mode;
        cfg.required_checks = required_checks;
        self.cp.store.create_repo(cfg).unwrap();
    }

    fn add_open_change(&self, name: &str, id: &str, head_char: char) -> i64 {
        let mut ch = zero_change();
        ch.change_id = id.to_string();
        ch.title = id.to_string();
        ch.source_ref = format!("refs/heads/{id}");
        ch.target_branch = "main".to_string();
        ch.base_oid = "b".repeat(40);
        ch.head_oid = head_char.to_string().repeat(40);
        ch.state = ChangeStateKind::Open;
        self.cp.store.upsert_change("o", name, ch).unwrap().number
    }

    fn record_att(
        &self,
        name: &str,
        check_id: &str,
        base_oid: &str,
        head_oid: &str,
        policy_hash: &str,
        verdict: AttestationVerdictKind,
    ) {
        self.cp
            .store
            .add_attestation(
                "o",
                name,
                Attestation {
                    id: format!("att-{check_id}-{head_oid}"),
                    check_id: check_id.to_string(),
                    base_oid: base_oid.to_string(),
                    head_oid: head_oid.to_string(),
                    policy_hash: policy_hash.to_string(),
                    verdict,
                    base_also_failed: false,
                    duration_ms: 5,
                    summary: String::new(),
                    artifact_digest: String::new(),
                    created_by: "ci".to_string(),
                    recorded_at: Timestamp::now_utc(),
                },
            )
            .unwrap();
    }
}

impl Drop for WiringHarness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn mode_pairs() -> [(RepoModeKind, GraftReconcileGatesRepoMode); 3] {
    [
        (RepoModeKind::Primary, GraftReconcileGatesRepoMode::Primary),
        (
            RepoModeKind::ShadowReadOnly,
            GraftReconcileGatesRepoMode::ShadowReadOnly,
        ),
        (
            RepoModeKind::ShadowWriteThrough,
            GraftReconcileGatesRepoMode::ShadowWriteThrough,
        ),
    ]
}

fn rel_pairs() -> [(PeerRelation, GraftReconcileGatesPeerRel); 7] {
    [
        (
            PeerRelation::EmptyBoth {},
            GraftReconcileGatesPeerRel::EmptyBoth,
        ),
        (
            PeerRelation::LocalOnly {},
            GraftReconcileGatesPeerRel::LocalOnly,
        ),
        (
            PeerRelation::PeerOnly {},
            GraftReconcileGatesPeerRel::PeerOnly,
        ),
        (PeerRelation::Equal {}, GraftReconcileGatesPeerRel::Equal),
        (
            PeerRelation::LocalAhead {},
            GraftReconcileGatesPeerRel::LocalAhead,
        ),
        (
            PeerRelation::PeerAhead {},
            GraftReconcileGatesPeerRel::PeerAhead,
        ),
        (
            PeerRelation::Diverged {
                merge_base: "a".repeat(40),
            },
            GraftReconcileGatesPeerRel::Diverged,
        ),
    ]
}

#[test]
fn controlplane_source_wires_all_wave9_cairn_kernels() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/controlplane.rs");
    let full = std::fs::read_to_string(&path).expect("read controlplane.rs");
    let prod = full
        .split("\n#[cfg(test)]\nmod wave1_tests")
        .next()
        .unwrap_or(&full);
    for needle in [
        "graft_reconcile_gates_decide_batch_execute(",
        "graft_reconcile_gates_decide_batch_saga_rollback(",
        "graft_reconcile_gates_decide_peer_self_heal(",
        "cairn_batch_execute_verdict(",
        "cairn_batch_saga_outcome(",
        "cairn_peer_self_heal_action(",
    ] {
        assert!(
            prod.contains(needle),
            "controlplane.rs production code must invoke `{needle}`"
        );
    }
}

#[test]
fn batch_execute_verdict_matches_verified_kernel_exhaustively() {
    let atts = [
        GraftReconcileGatesAttestationDecision::Pass,
        GraftReconcileGatesAttestationDecision::Hold,
        GraftReconcileGatesAttestationDecision::Evict,
    ];
    let mut seen = [false; 7];
    let mut count = 0usize;
    for (mode, cairn_mode) in mode_pairs() {
        for base_matches in [false, true] {
            for digest_matches in [false, true] {
                for has_spec_commit in [false, true] {
                    for att_dec in atts {
                        for changes_fresh in [false, true] {
                            let got = cairn_batch_execute_verdict(
                                mode,
                                base_matches,
                                digest_matches,
                                has_spec_commit,
                                att_dec,
                                changes_fresh,
                            );
                            let want = graft_reconcile_gates_decide_batch_execute(
                                cairn_mode,
                                base_matches,
                                digest_matches,
                                has_spec_commit,
                                att_dec,
                                changes_fresh,
                            );
                            assert_eq!(got, want);
                            seen[got.as_i32() as usize] = true;
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 144);
    assert!(seen.into_iter().all(|v| v));
}

#[test]
fn batch_saga_outcome_matches_verified_kernel_exhaustively() {
    let mut seen = [false; 3];
    for guard_missed in [false, true] {
        for ref_reverted in [false, true] {
            for ref_at_base in [false, true] {
                let got = cairn_batch_saga_outcome(guard_missed, ref_reverted, ref_at_base);
                let want = graft_reconcile_gates_decide_batch_saga_rollback(
                    guard_missed,
                    ref_reverted,
                    ref_at_base,
                );
                assert_eq!(got, want);
                if guard_missed && !ref_reverted && !ref_at_base {
                    assert_ne!(got, GraftReconcileGatesSagaOutcome::RollbackChanges);
                }
                seen[got.as_i32() as usize] = true;
            }
        }
    }
    assert!(seen.into_iter().all(|v| v));
}

#[test]
fn peer_self_heal_action_and_failure_buckets_match_verified_kernel() {
    assert_eq!(
        cairn_peer_failure_bucket(0),
        GraftReconcileGatesFailureBucket::FailuresNone
    );
    for cf in 1..PEER_FAILURE_HIGH_THRESHOLD {
        assert_eq!(
            cairn_peer_failure_bucket(cf),
            GraftReconcileGatesFailureBucket::FailuresLow
        );
    }
    for cf in [PEER_FAILURE_HIGH_THRESHOLD, 10, u32::MAX] {
        assert_eq!(
            cairn_peer_failure_bucket(cf),
            GraftReconcileGatesFailureBucket::FailuresHigh
        );
    }

    let mut seen = [false; 6];
    for (mode, cairn_mode) in mode_pairs() {
        for (rel, cairn_rel) in rel_pairs() {
            for merge_clean in [false, true] {
                for auto_heal_enabled in [false, true] {
                    for cf in [0u32, 1, 4, 5, 12] {
                        let got = cairn_peer_self_heal_action(
                            mode,
                            &rel,
                            merge_clean,
                            auto_heal_enabled,
                            cf,
                        );
                        let want = graft_reconcile_gates_decide_peer_self_heal(
                            cairn_mode,
                            cairn_rel,
                            merge_clean,
                            auto_heal_enabled,
                            cairn_peer_failure_bucket(cf),
                        );
                        assert_eq!(got, want, "mode={mode:?} rel={rel:?} cf={cf}");
                        seen[got.as_i32() as usize] = true;
                    }
                }
            }
        }
    }
    assert!(seen.into_iter().all(|v| v));
}

#[test]
fn live_execute_train_batch_verifies_every_gate_verdict_branch() {
    let h = WiringHarness::new("batch-gates");
    h.create_repo(
        "shadow",
        RepoModeKind::ShadowReadOnly,
        Some("https://example.com/s.git"),
        vec![],
    );
    h.create_repo(
        "swt",
        RepoModeKind::ShadowWriteThrough,
        Some("https://example.com/swt.git"),
        vec![],
    );
    for shadow_name in ["shadow", "swt"] {
        let err =
            h.cp.execute_train_batch(
                "o",
                shadow_name,
                &TrainBatchExecuteRequest::default(),
                "maint",
            )
            .unwrap_err();
        assert!(matches!(err, CpError::Invalid(_)), "{shadow_name}: {err}");
    }
    assert!(h.dp.update_ref_requests.lock().unwrap().is_empty());

    h.create_repo("r", RepoModeKind::Primary, None, vec!["ci/gate".into()]);
    let n1 = h.add_open_change("r", "chg-1", 'c');
    let plan =
        h.cp.plan_train_batch(
            "o",
            "r",
            &TrainBatchRequest {
                changes: vec![n1],
                max_batch: 0,
                materialize: true,
                previous_base_oid: String::new(),
            },
            "maint",
        )
        .unwrap();
    h.dp.update_ref_requests.lock().unwrap().clear();

    // Base drift -> Conflict.
    let err =
        h.cp.execute_train_batch(
            "o",
            "r",
            &TrainBatchExecuteRequest {
                changes: vec![n1],
                batch_digest: plan.batch_digest.clone(),
                base_oid: "1".repeat(40),
            },
            "maint",
        )
        .unwrap_err();
    assert!(
        matches!(err, CpError::Conflict(ref m) if m.contains("base_oid mismatch")),
        "{err}"
    );

    // Digest mismatch -> Conflict.
    let err =
        h.cp.execute_train_batch(
            "o",
            "r",
            &TrainBatchExecuteRequest {
                changes: vec![n1],
                batch_digest: "0".repeat(64),
                base_oid: plan.base_oid.clone(),
            },
            "maint",
        )
        .unwrap_err();
    assert!(
        matches!(err, CpError::Conflict(ref m) if m.contains("batch_digest mismatch")),
        "{err}"
    );

    // Missing required attestation -> Conflict.
    let valid_req = TrainBatchExecuteRequest {
        changes: vec![n1],
        batch_digest: plan.batch_digest.clone(),
        base_oid: plan.base_oid.clone(),
    };
    let err =
        h.cp.execute_train_batch("o", "r", &valid_req, "maint")
            .unwrap_err();
    assert!(
        matches!(err, CpError::Conflict(ref m) if m.contains("attestations incomplete") && m.contains("missing=[ci/gate]")),
        "{err}"
    );

    // Failing attestation -> Conflict.
    h.record_att(
        "r",
        "ci/gate",
        &plan.base_oid,
        &plan.speculative_commit_oid,
        &plan.policy_hash,
        AttestationVerdictKind::Fail,
    );
    let err =
        h.cp.execute_train_batch("o", "r", &valid_req, "maint")
            .unwrap_err();
    assert!(
        matches!(err, CpError::Conflict(ref m) if m.contains("attestations incomplete") && m.contains("failed=[ci/gate]")),
        "{err}"
    );
    assert!(
        !h.dp
            .update_ref_requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.r#ref == "refs/heads/main"),
        "rejected execute must never move main"
    );

    // Passing attestation + concurrent change mutation during materialize -> Conflict.
    h.record_att(
        "r",
        "ci/gate",
        &plan.base_oid,
        &plan.speculative_commit_oid,
        &plan.policy_hash,
        AttestationVerdictKind::Pass,
    );
    let store_for_hook = Arc::clone(&h.cp.store);
    *h.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req| {
        if req.r#ref.starts_with("refs/graft/train/batch/") {
            let _ = store_for_hook.update_change_if(
                "o",
                "r",
                n1,
                |_| true,
                |c| c.head_oid = "d".repeat(40),
            );
        }
    }));
    let err =
        h.cp.execute_train_batch("o", "r", &valid_req, "maint")
            .unwrap_err();
    assert!(
        matches!(err, CpError::Conflict(ref m) if m.contains("changed concurrently")),
        "{err}"
    );
    assert!(
        !h.dp
            .update_ref_requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.r#ref == "refs/heads/main")
    );

    // Fresh execute succeeds atomically.
    *h.dp.on_update_ref.lock().unwrap() = None;
    let plan2 =
        h.cp.plan_train_batch(
            "o",
            "r",
            &TrainBatchRequest {
                changes: vec![n1],
                max_batch: 0,
                materialize: true,
                previous_base_oid: String::new(),
            },
            "maint",
        )
        .unwrap();
    h.record_att(
        "r",
        "ci/gate",
        &plan2.base_oid,
        &plan2.speculative_commit_oid,
        &plan2.policy_hash,
        AttestationVerdictKind::Pass,
    );
    h.dp.update_ref_requests.lock().unwrap().clear();
    let rep =
        h.cp.execute_train_batch(
            "o",
            "r",
            &TrainBatchExecuteRequest {
                changes: vec![n1],
                batch_digest: plan2.batch_digest,
                base_oid: plan2.base_oid,
            },
            "maint",
        )
        .unwrap();
    assert_eq!(rep.landed_changes, vec![n1]);
    assert_eq!(rep.new_base_oid, plan2.speculative_commit_oid);
    assert_eq!(
        h.cp.store.get_change("o", "r", n1).unwrap().state,
        ChangeStateKind::Merged
    );
    assert_eq!(
        h.dp.update_ref_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.r#ref == "refs/heads/main")
            .count(),
        1
    );
}

#[test]
fn live_execute_train_batch_saga_rollback_and_halt_branches() {
    // Branch 1: RollbackChanges when DP ref reverts cleanly.
    let h = WiringHarness::new("saga-rollback");
    h.create_repo("r", RepoModeKind::Primary, None, vec!["ci/gate".into()]);
    let n1 = h.add_open_change("r", "chg-rb", 'c');
    let plan =
        h.cp.plan_train_batch(
            "o",
            "r",
            &TrainBatchRequest {
                changes: vec![n1],
                max_batch: 0,
                materialize: true,
                previous_base_oid: String::new(),
            },
            "maint",
        )
        .unwrap();
    h.record_att(
        "r",
        "ci/gate",
        &plan.base_oid,
        &plan.speculative_commit_oid,
        &plan.policy_hash,
        AttestationVerdictKind::Pass,
    );
    let base_oid = plan.base_oid.clone();
    let store_rb = Arc::clone(&h.cp.store);
    *h.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req| {
        if req.r#ref == "refs/heads/main" && req.new_oid != base_oid {
            let _ =
                store_rb.update_change_if("o", "r", n1, |_| true, |c| c.head_oid = "e".repeat(40));
        }
    }));
    h.dp.update_ref_requests.lock().unwrap().clear();
    let err =
        h.cp.execute_train_batch(
            "o",
            "r",
            &TrainBatchExecuteRequest {
                changes: vec![n1],
                batch_digest: plan.batch_digest,
                base_oid: plan.base_oid.clone(),
            },
            "maint",
        )
        .unwrap_err();
    assert!(
        matches!(err, CpError::Storage(ref m) if m.contains("reverted=true")),
        "{err}"
    );
    let main_reqs: Vec<_> =
        h.dp.update_ref_requests
            .lock()
            .unwrap()
            .iter()
            .filter(|r| r.r#ref == "refs/heads/main")
            .cloned()
            .collect();
    assert_eq!(
        main_reqs.len(),
        2,
        "expected forward + revert CAS: {main_reqs:?}"
    );
    assert_eq!(main_reqs[1].new_oid, plan.base_oid);
    assert_eq!(
        h.cp.store.get_change("o", "r", n1).unwrap().state,
        ChangeStateKind::Open
    );

    // Branch 2: HaltBranchStillMoved when revert fails and branch stays moved.
    let h2 = WiringHarness::new("saga-halt");
    h2.create_repo("r", RepoModeKind::Primary, None, vec!["ci/gate".into()]);
    let c1 = h2.add_open_change("r", "chg-h1", 'c');
    let c2 = h2.add_open_change("r", "chg-h2", 'f');
    let plan2 = h2
        .cp
        .plan_train_batch(
            "o",
            "r",
            &TrainBatchRequest {
                changes: vec![c1, c2],
                max_batch: 0,
                materialize: true,
                previous_base_oid: String::new(),
            },
            "maint",
        )
        .unwrap();
    h2.record_att(
        "r",
        "ci/gate",
        &plan2.base_oid,
        &plan2.speculative_commit_oid,
        &plan2.policy_hash,
        AttestationVerdictKind::Pass,
    );
    let base2 = plan2.base_oid.clone();
    let base2_fail = plan2.base_oid.clone();
    let store_h2 = Arc::clone(&h2.cp.store);
    let dp_h2 = Arc::clone(&h2.dp);
    *h2.dp.on_update_ref.lock().unwrap() = Some(Arc::new(move |req| {
        if req.r#ref == "refs/heads/main" && req.new_oid != base2 {
            let _ =
                store_h2.update_change_if("o", "r", c2, |_| true, |c| c.head_oid = "9".repeat(40));
            *dp_h2.resolve_ref_oid_override.lock().unwrap() = Some(req.new_oid.clone());
        }
    }));
    *h2.dp.fail_update_ref.lock().unwrap() = Some(Arc::new(move |req| {
        req.r#ref == "refs/heads/main" && req.new_oid == base2_fail
    }));
    let err = h2
        .cp
        .execute_train_batch(
            "o",
            "r",
            &TrainBatchExecuteRequest {
                changes: vec![c1, c2],
                batch_digest: plan2.batch_digest,
                base_oid: plan2.base_oid,
            },
            "maint",
        )
        .unwrap_err();
    assert!(
        matches!(err, CpError::Storage(ref m) if m.contains("reverted=false") && m.contains("ReconcileRequired")),
        "{err}"
    );
    assert_eq!(
        h2.cp.store.get_change("o", "r", c1).unwrap().state,
        ChangeStateKind::Merged,
        "HaltBranchStillMoved must not roll back CP store while DP branch stays moved"
    );
    assert_eq!(
        h2.cp.store.get_change("o", "r", c2).unwrap().state,
        ChangeStateKind::Open
    );
}

#[test]
fn live_try_heal_diverged_peer_and_auto_heal_verify_every_verdict_branch() {
    let h = WiringHarness::new("peer-heal");
    let peer_url = "https://example.com/peer.git";
    let peer_oid = "c".repeat(40);

    // Non-primary -> Invalid / auto-heal Ok(None).
    h.create_repo(
        "shadow",
        RepoModeKind::ShadowReadOnly,
        Some(peer_url),
        vec![],
    );
    assert!(matches!(
        h.cp.try_heal_diverged_peer("o", "shadow", "maint"),
        Err(CpError::Invalid(_))
    ));
    assert!(
        h.cp.maybe_auto_heal_diverged_peer("o", "shadow", "maint", true)
            .unwrap()
            .is_none()
    );

    h.create_repo("pri", RepoModeKind::Primary, Some(peer_url), vec![]);

    // Non-diverged -> Conflict / auto-heal Ok(None).
    h.cp.store
        .update_peer_status(
            "o",
            "pri",
            PeerStatus {
                repo: "o/pri".into(),
                peer_url: peer_url.into(),
                branch: "main".into(),
                state: PeerSyncState::Synced {},
                relation: PeerRelation::Equal {},
                ..PeerStatus::default()
            },
        )
        .unwrap();
    assert!(matches!(
        h.cp.try_heal_diverged_peer("o", "pri", "maint"),
        Err(CpError::Conflict(ref m)) if m.contains("not in diverged state")
    ));
    assert!(
        h.cp.maybe_auto_heal_diverged_peer("o", "pri", "maint", true)
            .unwrap()
            .is_none()
    );

    let div_num = h.add_open_change("pri", "peer-diverged-abc", 'c');
    let set_diverged = |cf: u32| {
        h.cp.store
            .update_peer_status(
                "o",
                "pri",
                PeerStatus {
                    repo: "o/pri".into(),
                    peer_url: peer_url.into(),
                    branch: "main".into(),
                    state: PeerSyncState::Diverged {},
                    relation: PeerRelation::Diverged {
                        merge_base: "b".repeat(40),
                    },
                    diverged_change_number: div_num,
                    last_diverged_peer_oid: peer_oid.clone(),
                    consecutive_failures: cf,
                    ..PeerStatus::default()
                },
            )
            .unwrap();
    };

    // Circuit open -> Conflict / auto-heal Ok(None), zero land calls.
    set_diverged(PEER_FAILURE_HIGH_THRESHOLD);
    assert!(matches!(
        h.cp.try_heal_diverged_peer("o", "pri", "maint"),
        Err(CpError::Conflict(ref m)) if m.contains("circuit open")
    ));
    assert!(
        h.cp.maybe_auto_heal_diverged_peer("o", "pri", "maint", true)
            .unwrap()
            .is_none()
    );
    assert!(!h.dp.calls.lock().unwrap().iter().any(|c| c == "land"));

    // Auto-heal disabled -> Ok(None), zero land calls.
    set_diverged(0);
    assert!(
        h.cp.maybe_auto_heal_diverged_peer("o", "pri", "maint", false)
            .unwrap()
            .is_none()
    );
    assert!(!h.dp.calls.lock().unwrap().iter().any(|c| c == "land"));

    // Semantic conflict -> ConflictManualRequired, never calls land_change_with_mode.
    *h.dp.conflict.lock().unwrap() = true;
    let conflict_rep = h.cp.try_heal_diverged_peer("o", "pri", "maint").unwrap();
    assert_eq!(
        conflict_rep.outcome,
        PeerHealOutcome::ConflictManualRequired {
            conflict_paths: vec!["web/src/app.ts".to_string()],
        }
    );
    assert!(!h.dp.calls.lock().unwrap().iter().any(|c| c == "land"));
    assert!(matches!(
        h.cp.heal_diverged_peer("o", "pri", "maint"),
        Err(CpError::Conflict(_))
    ));
    assert_eq!(
        h.cp.store.get_change("o", "pri", div_num).unwrap().state,
        ChangeStateKind::Open
    );

    // Clean heal with auto_heal_enabled=true -> LandMode::Merge {}, Merged + Synced.
    *h.dp.conflict.lock().unwrap() = false;
    let land_modes = Arc::new(Mutex::new(Vec::new()));
    let modes_cb = Arc::clone(&land_modes);
    *h.dp.on_land.lock().unwrap() = Some(Arc::new(move |req| {
        modes_cb.lock().unwrap().push(req.mode);
    }));
    let healed =
        h.cp.maybe_auto_heal_diverged_peer("o", "pri", "maint", true)
            .unwrap()
            .expect("clean diverged peer should auto-heal");
    assert_eq!(healed.outcome, PeerHealOutcome::HealedSynced {});
    assert_eq!(healed.peer_status.state, PeerSyncState::Synced {});
    assert_eq!(*land_modes.lock().unwrap(), vec![LandMode::Merge {}]);
    assert_eq!(
        h.cp.store.get_change("o", "pri", div_num).unwrap().state,
        ChangeStateKind::Merged
    );
}
