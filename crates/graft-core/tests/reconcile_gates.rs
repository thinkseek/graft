//! Exhaustive parity + proof-pin tests for the Cairn-verified reconcile and
//! gating kernels (`spec/cairn/reconcile_and_gates.ca`,
//! `spec/cairn/reconcile_and_gates.proof.json`).

use std::path::PathBuf;

use graft_core::model::{RepoModeKind, validate_repo_mode_transition};
use graft_core::reconcile_gates_verified::{
    GraftReconcileGatesAttestationDecision, GraftReconcileGatesBatchExecuteVerdict,
    GraftReconcileGatesDriftClass, GraftReconcileGatesFailureBucket,
    GraftReconcileGatesModeTransitionVerdict, GraftReconcileGatesPeerHealAction,
    GraftReconcileGatesPeerRel, GraftReconcileGatesReconcileAction, GraftReconcileGatesRepoMode,
    GraftReconcileGatesSagaOutcome, GraftReconcileGatesScanOutcome,
    graft_reconcile_gates_decide_attestation_gate, graft_reconcile_gates_decide_batch_execute,
    graft_reconcile_gates_decide_batch_saga_rollback, graft_reconcile_gates_decide_main_drift,
    graft_reconcile_gates_decide_mode_transition, graft_reconcile_gates_decide_peer_reconcile,
    graft_reconcile_gates_decide_peer_self_heal, graft_reconcile_gates_decide_tree_scan_outcome,
};
use sha2::{Digest, Sha256};

const MODES: [GraftReconcileGatesRepoMode; 3] = [
    GraftReconcileGatesRepoMode::Primary,
    GraftReconcileGatesRepoMode::ShadowReadOnly,
    GraftReconcileGatesRepoMode::ShadowWriteThrough,
];

const RELATIONS: [GraftReconcileGatesPeerRel; 7] = [
    GraftReconcileGatesPeerRel::EmptyBoth,
    GraftReconcileGatesPeerRel::LocalOnly,
    GraftReconcileGatesPeerRel::PeerOnly,
    GraftReconcileGatesPeerRel::Equal,
    GraftReconcileGatesPeerRel::LocalAhead,
    GraftReconcileGatesPeerRel::PeerAhead,
    GraftReconcileGatesPeerRel::Diverged,
];

const ATTESTATION_DECISIONS: [GraftReconcileGatesAttestationDecision; 3] = [
    GraftReconcileGatesAttestationDecision::Pass,
    GraftReconcileGatesAttestationDecision::Hold,
    GraftReconcileGatesAttestationDecision::Evict,
];

const FAILURE_BUCKETS: [GraftReconcileGatesFailureBucket; 3] = [
    GraftReconcileGatesFailureBucket::FailuresNone,
    GraftReconcileGatesFailureBucket::FailuresLow,
    GraftReconcileGatesFailureBucket::FailuresHigh,
];

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn cairn_reconcile_gates_proof_pins_source_and_generated_rust() {
    let root = workspace_root();
    let proof_raw = std::fs::read_to_string(root.join("spec/cairn/reconcile_and_gates.proof.json"))
        .expect("proof");
    let proof: serde_json::Value = serde_json::from_str(&proof_raw).expect("parse proof json");
    assert_eq!(proof["schema"], "cairn.proof.v1");
    assert_eq!(proof["extern_policy"], "require_real");
    assert_eq!(proof["sources"][0]["path"], "reconcile_and_gates.ca");
    assert_eq!(proof["verified_cases"].as_u64().unwrap_or(0), 487);

    let ca_bytes = std::fs::read(root.join("spec/cairn/reconcile_and_gates.ca")).expect("read .ca");
    let want_ca = proof["sources"][0]["sha256"]
        .as_str()
        .expect("source sha256");
    assert_eq!(
        sha256_hex(&ca_bytes),
        want_ca,
        "spec/cairn/reconcile_and_gates.ca drifted from spec/cairn/reconcile_and_gates.proof.json"
    );

    let rs_bytes = std::fs::read(root.join("crates/graft-core/src/reconcile_gates_verified.rs"))
        .expect("read generated rust");
    let want_rs = proof["rust_sha256"].as_str().expect("rust_sha256");
    assert_eq!(
        sha256_hex(&rs_bytes),
        want_rs,
        "crates/graft-core/src/reconcile_gates_verified.rs drifted from reconcile_and_gates.proof.json"
    );
}

#[test]
fn decide_peer_reconcile_is_exhaustive_over_modes_and_relations() {
    let mut count = 0usize;
    for mode in MODES {
        for relation in RELATIONS {
            let got = graft_reconcile_gates_decide_peer_reconcile(mode, relation);
            let want = match (mode, relation) {
                (GraftReconcileGatesRepoMode::ShadowReadOnly, _)
                | (GraftReconcileGatesRepoMode::ShadowWriteThrough, _) => {
                    GraftReconcileGatesReconcileAction::RejectNonPrimary
                }
                (
                    GraftReconcileGatesRepoMode::Primary,
                    GraftReconcileGatesPeerRel::EmptyBoth | GraftReconcileGatesPeerRel::Equal,
                ) => GraftReconcileGatesReconcileAction::NoOpSynced,
                (
                    GraftReconcileGatesRepoMode::Primary,
                    GraftReconcileGatesPeerRel::PeerOnly | GraftReconcileGatesPeerRel::PeerAhead,
                ) => GraftReconcileGatesReconcileAction::FastForwardLocal,
                (
                    GraftReconcileGatesRepoMode::Primary,
                    GraftReconcileGatesPeerRel::LocalOnly | GraftReconcileGatesPeerRel::LocalAhead,
                ) => GraftReconcileGatesReconcileAction::PushUpstream,
                (GraftReconcileGatesRepoMode::Primary, GraftReconcileGatesPeerRel::Diverged) => {
                    GraftReconcileGatesReconcileAction::MarkDiverged
                }
            };
            assert_eq!(got, want, "decide_peer_reconcile({mode:?}, {relation:?})");
            if mode == GraftReconcileGatesRepoMode::ShadowReadOnly {
                assert_ne!(got, GraftReconcileGatesReconcileAction::PushUpstream);
                assert_ne!(got, GraftReconcileGatesReconcileAction::MarkDiverged);
                assert_ne!(got, GraftReconcileGatesReconcileAction::FastForwardLocal);
            }
            if mode == GraftReconcileGatesRepoMode::Primary
                && relation == GraftReconcileGatesPeerRel::Diverged
            {
                assert_eq!(got, GraftReconcileGatesReconcileAction::MarkDiverged);
            }
            count += 1;
        }
    }
    assert_eq!(count, 21);
}

#[test]
fn decide_main_drift_is_exhaustive_and_fail_closed() {
    let mut count = 0usize;
    for same_base in [false, true] {
        for prev_is_zero in [false, true] {
            for prev_is_ancestor in [false, true] {
                for paths_complete in [false, true] {
                    for has_overlap in [false, true] {
                        let got = graft_reconcile_gates_decide_main_drift(
                            same_base,
                            prev_is_zero,
                            prev_is_ancestor,
                            paths_complete,
                            has_overlap,
                        );
                        let want = if same_base {
                            GraftReconcileGatesDriftClass::Unchanged
                        } else if prev_is_zero || !prev_is_ancestor || !paths_complete {
                            GraftReconcileGatesDriftClass::Unverifiable
                        } else if has_overlap {
                            GraftReconcileGatesDriftClass::Overlapping
                        } else {
                            GraftReconcileGatesDriftClass::DisjointClean
                        };
                        assert_eq!(
                            got, want,
                            "decide_main_drift({same_base}, {prev_is_zero}, {prev_is_ancestor}, {paths_complete}, {has_overlap})"
                        );
                        if prev_is_zero || !prev_is_ancestor || !paths_complete {
                            assert_ne!(got, GraftReconcileGatesDriftClass::DisjointClean);
                        }
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 32);
}

#[test]
fn decide_tree_scan_outcome_is_exhaustive_and_fail_closed() {
    let mut count = 0usize;
    for was_truncated in [false, true] {
        for has_findings in [false, true] {
            let got = graft_reconcile_gates_decide_tree_scan_outcome(was_truncated, has_findings);
            let want = if was_truncated {
                GraftReconcileGatesScanOutcome::Truncated
            } else if has_findings {
                GraftReconcileGatesScanOutcome::Findings
            } else {
                GraftReconcileGatesScanOutcome::Clean
            };
            assert_eq!(
                got, want,
                "decide_tree_scan_outcome({was_truncated}, {has_findings})"
            );
            count += 1;
        }
    }
    assert_eq!(count, 4);
}

#[test]
fn decide_attestation_gate_is_exhaustive_and_fail_closed() {
    let mut count = 0usize;
    for has_required_checks in [false, true] {
        for all_exact_pass in [false, true] {
            for any_non_base_fail in [false, true] {
                let got = graft_reconcile_gates_decide_attestation_gate(
                    has_required_checks,
                    all_exact_pass,
                    any_non_base_fail,
                );
                let want = if any_non_base_fail {
                    GraftReconcileGatesAttestationDecision::Evict
                } else if has_required_checks && !all_exact_pass {
                    GraftReconcileGatesAttestationDecision::Hold
                } else if all_exact_pass {
                    GraftReconcileGatesAttestationDecision::Pass
                } else {
                    GraftReconcileGatesAttestationDecision::Hold
                };
                assert_eq!(
                    got, want,
                    "decide_attestation_gate({has_required_checks}, {all_exact_pass}, {any_non_base_fail})"
                );
                if any_non_base_fail {
                    assert_eq!(got, GraftReconcileGatesAttestationDecision::Evict);
                }
                if has_required_checks && !all_exact_pass {
                    assert_ne!(got, GraftReconcileGatesAttestationDecision::Pass);
                }
                count += 1;
            }
        }
    }
    assert_eq!(count, 8);
}

#[test]
fn decide_batch_execute_is_exhaustive_and_precedence_ordered() {
    let all_verdicts = [
        GraftReconcileGatesBatchExecuteVerdict::ExecuteAtomic,
        GraftReconcileGatesBatchExecuteVerdict::RejectNonPrimary,
        GraftReconcileGatesBatchExecuteVerdict::RejectBaseDrift,
        GraftReconcileGatesBatchExecuteVerdict::RejectDigestMismatch,
        GraftReconcileGatesBatchExecuteVerdict::RejectUnmaterialized,
        GraftReconcileGatesBatchExecuteVerdict::RejectAttestationIncomplete,
        GraftReconcileGatesBatchExecuteVerdict::RejectConcurrentChange,
    ];
    for v in all_verdicts {
        assert_eq!(
            GraftReconcileGatesBatchExecuteVerdict::from_i32(v.as_i32()),
            Some(v)
        );
    }
    assert_eq!(GraftReconcileGatesBatchExecuteVerdict::from_i32(-1), None);
    assert_eq!(GraftReconcileGatesBatchExecuteVerdict::from_i32(7), None);

    let mut seen = [false; 7];
    let mut count = 0usize;
    for mode in MODES {
        for base_matches in [false, true] {
            for digest_matches in [false, true] {
                for has_spec_commit in [false, true] {
                    for att in ATTESTATION_DECISIONS {
                        for changes_fresh in [false, true] {
                            let got = graft_reconcile_gates_decide_batch_execute(
                                mode,
                                base_matches,
                                digest_matches,
                                has_spec_commit,
                                att,
                                changes_fresh,
                            );
                            let want = if mode != GraftReconcileGatesRepoMode::Primary {
                                GraftReconcileGatesBatchExecuteVerdict::RejectNonPrimary
                            } else if !base_matches {
                                GraftReconcileGatesBatchExecuteVerdict::RejectBaseDrift
                            } else if !digest_matches {
                                GraftReconcileGatesBatchExecuteVerdict::RejectDigestMismatch
                            } else if !has_spec_commit {
                                GraftReconcileGatesBatchExecuteVerdict::RejectUnmaterialized
                            } else if att != GraftReconcileGatesAttestationDecision::Pass {
                                GraftReconcileGatesBatchExecuteVerdict::RejectAttestationIncomplete
                            } else if !changes_fresh {
                                GraftReconcileGatesBatchExecuteVerdict::RejectConcurrentChange
                            } else {
                                GraftReconcileGatesBatchExecuteVerdict::ExecuteAtomic
                            };
                            assert_eq!(
                                got, want,
                                "decide_batch_execute({mode:?}, {base_matches}, {digest_matches}, {has_spec_commit}, {att:?}, {changes_fresh})"
                            );
                            let all_ok = mode == GraftReconcileGatesRepoMode::Primary
                                && base_matches
                                && digest_matches
                                && has_spec_commit
                                && att == GraftReconcileGatesAttestationDecision::Pass
                                && changes_fresh;
                            assert_eq!(
                                got == GraftReconcileGatesBatchExecuteVerdict::ExecuteAtomic,
                                all_ok
                            );
                            seen[got.as_i32() as usize] = true;
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 144);
    assert!(seen.into_iter().all(|v| v), "all 7 verdicts reachable");
}

#[test]
fn decide_batch_saga_rollback_is_exhaustive_and_branch_safe() {
    let all_outcomes = [
        GraftReconcileGatesSagaOutcome::CommitOk,
        GraftReconcileGatesSagaOutcome::RollbackChanges,
        GraftReconcileGatesSagaOutcome::HaltBranchStillMoved,
    ];
    for o in all_outcomes {
        assert_eq!(
            GraftReconcileGatesSagaOutcome::from_i32(o.as_i32()),
            Some(o)
        );
    }
    assert_eq!(GraftReconcileGatesSagaOutcome::from_i32(-1), None);
    assert_eq!(GraftReconcileGatesSagaOutcome::from_i32(3), None);

    let mut seen = [false; 3];
    let mut count = 0usize;
    for guard_missed in [false, true] {
        for ref_reverted in [false, true] {
            for ref_at_base in [false, true] {
                let got = graft_reconcile_gates_decide_batch_saga_rollback(
                    guard_missed,
                    ref_reverted,
                    ref_at_base,
                );
                let want = if !guard_missed {
                    GraftReconcileGatesSagaOutcome::CommitOk
                } else if ref_reverted || ref_at_base {
                    GraftReconcileGatesSagaOutcome::RollbackChanges
                } else {
                    GraftReconcileGatesSagaOutcome::HaltBranchStillMoved
                };
                assert_eq!(
                    got, want,
                    "decide_batch_saga_rollback({guard_missed}, {ref_reverted}, {ref_at_base})"
                );
                if guard_missed && !ref_reverted && !ref_at_base {
                    assert_ne!(got, GraftReconcileGatesSagaOutcome::RollbackChanges);
                }
                seen[got.as_i32() as usize] = true;
                count += 1;
            }
        }
    }
    assert_eq!(count, 8);
    assert!(seen.into_iter().all(|v| v), "all 3 saga outcomes reachable");
}

#[test]
fn decide_mode_transition_is_exhaustive_and_matches_model_validator() {
    let mode_pairs = [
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
    for v in [
        GraftReconcileGatesModeTransitionVerdict::Allow,
        GraftReconcileGatesModeTransitionVerdict::DenyShadowWithoutUpstream,
    ] {
        assert_eq!(
            GraftReconcileGatesModeTransitionVerdict::from_i32(v.as_i32()),
            Some(v)
        );
    }
    assert_eq!(GraftReconcileGatesModeTransitionVerdict::from_i32(-1), None);
    assert_eq!(GraftReconcileGatesModeTransitionVerdict::from_i32(2), None);

    let mut count = 0usize;
    for (old_model, old_cairn) in mode_pairs {
        for (new_model, new_cairn) in mode_pairs {
            for has_upstream in [false, true] {
                let got = graft_reconcile_gates_decide_mode_transition(
                    old_cairn,
                    new_cairn,
                    has_upstream,
                );
                let want = if new_cairn == GraftReconcileGatesRepoMode::Primary || has_upstream {
                    GraftReconcileGatesModeTransitionVerdict::Allow
                } else {
                    GraftReconcileGatesModeTransitionVerdict::DenyShadowWithoutUpstream
                };
                assert_eq!(
                    got, want,
                    "decide_mode_transition({old_cairn:?}, {new_cairn:?}, {has_upstream})"
                );
                let samples: [&str; 2] = if has_upstream {
                    [
                        "https://example.com/org/repo.git",
                        "  https://example.com/org/repo.git  ",
                    ]
                } else {
                    ["", "   \t\n  "]
                };
                for upstream in samples {
                    let res = validate_repo_mode_transition(old_model, new_model, upstream);
                    match want {
                        GraftReconcileGatesModeTransitionVerdict::Allow => {
                            assert_eq!(res, Ok(()));
                        }
                        GraftReconcileGatesModeTransitionVerdict::DenyShadowWithoutUpstream => {
                            let verb = if old_model == new_model {
                                "keep"
                            } else {
                                "transition to"
                            };
                            let want_err = format!(
                                "cannot {verb} repository in {} mode without a non-empty \
                                 upstream_url (current mode is {})",
                                new_model.as_str(),
                                old_model.as_str()
                            );
                            assert_eq!(res, Err(want_err));
                        }
                    }
                }
                count += 1;
            }
        }
    }
    assert_eq!(count, 18);
}

#[test]
fn decide_peer_self_heal_is_exhaustive_and_never_auto_merges_conflicts() {
    for b in FAILURE_BUCKETS {
        assert_eq!(
            GraftReconcileGatesFailureBucket::from_i32(b.as_i32()),
            Some(b)
        );
    }
    assert_eq!(GraftReconcileGatesFailureBucket::from_i32(-1), None);
    assert_eq!(GraftReconcileGatesFailureBucket::from_i32(3), None);

    let all_actions = [
        GraftReconcileGatesPeerHealAction::NoOp,
        GraftReconcileGatesPeerHealAction::AutoMergeDiverged,
        GraftReconcileGatesPeerHealAction::OpenDivergedChange,
        GraftReconcileGatesPeerHealAction::BackoffRetry,
        GraftReconcileGatesPeerHealAction::EscalateCircuitOpen,
        GraftReconcileGatesPeerHealAction::RejectNonPrimary,
    ];
    for a in all_actions {
        assert_eq!(
            GraftReconcileGatesPeerHealAction::from_i32(a.as_i32()),
            Some(a)
        );
    }
    assert_eq!(GraftReconcileGatesPeerHealAction::from_i32(-1), None);
    assert_eq!(GraftReconcileGatesPeerHealAction::from_i32(6), None);

    let mut seen = [false; 6];
    let mut count = 0usize;
    for mode in MODES {
        for relation in RELATIONS {
            for merge_clean in [false, true] {
                for auto_heal_enabled in [false, true] {
                    for failures in FAILURE_BUCKETS {
                        let got = graft_reconcile_gates_decide_peer_self_heal(
                            mode,
                            relation,
                            merge_clean,
                            auto_heal_enabled,
                            failures,
                        );
                        let want = if mode != GraftReconcileGatesRepoMode::Primary {
                            GraftReconcileGatesPeerHealAction::RejectNonPrimary
                        } else if failures == GraftReconcileGatesFailureBucket::FailuresHigh {
                            GraftReconcileGatesPeerHealAction::EscalateCircuitOpen
                        } else if relation == GraftReconcileGatesPeerRel::Diverged {
                            if auto_heal_enabled && merge_clean {
                                GraftReconcileGatesPeerHealAction::AutoMergeDiverged
                            } else {
                                GraftReconcileGatesPeerHealAction::OpenDivergedChange
                            }
                        } else if failures == GraftReconcileGatesFailureBucket::FailuresLow {
                            GraftReconcileGatesPeerHealAction::BackoffRetry
                        } else {
                            GraftReconcileGatesPeerHealAction::NoOp
                        };
                        assert_eq!(
                            got, want,
                            "decide_peer_self_heal({mode:?}, {relation:?}, {merge_clean}, {auto_heal_enabled}, {failures:?})"
                        );
                        if !merge_clean || !auto_heal_enabled {
                            assert_ne!(got, GraftReconcileGatesPeerHealAction::AutoMergeDiverged);
                        }
                        if mode != GraftReconcileGatesRepoMode::Primary {
                            assert_eq!(got, GraftReconcileGatesPeerHealAction::RejectNonPrimary);
                        }
                        if mode == GraftReconcileGatesRepoMode::Primary
                            && failures == GraftReconcileGatesFailureBucket::FailuresHigh
                        {
                            assert_eq!(got, GraftReconcileGatesPeerHealAction::EscalateCircuitOpen);
                        }
                        seen[got.as_i32() as usize] = true;
                        count += 1;
                    }
                }
            }
        }
    }
    assert_eq!(count, 252);
    assert!(seen.into_iter().all(|v| v), "all 6 heal actions reachable");
}
