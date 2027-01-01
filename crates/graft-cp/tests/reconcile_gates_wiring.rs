//! Parity between `graft-cp` live state-machine helpers and the Cairn-verified
//! `graft_core::reconcile_gates_verified` kernel.

use graft_core::model::{
    Attestation, AttestationVerdictKind, MainDriftVerdict, PeerRelation, RepoModeKind, Timestamp,
};
use graft_core::reconcile_gates_verified::{
    GraftReconcileGatesAttestationDecision, GraftReconcileGatesDriftClass,
    GraftReconcileGatesPeerRel, GraftReconcileGatesReconcileAction, GraftReconcileGatesRepoMode,
    GraftReconcileGatesScanOutcome, graft_reconcile_gates_decide_main_drift,
    graft_reconcile_gates_decide_peer_reconcile, graft_reconcile_gates_decide_tree_scan_outcome,
};
use graft_cp::controlplane::{
    attestation_gate_decision, main_drift_verdict_from, peer_reconcile_action,
};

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
