//! Exhaustive parity + proof-pin tests for the Cairn-verified reconcile and
//! gating kernels (`spec/cairn/reconcile_and_gates.ca`,
//! `spec/cairn/reconcile_and_gates.proof.json`).

use std::path::PathBuf;

use graft_core::reconcile_gates_verified::{
    GraftReconcileGatesAttestationDecision, GraftReconcileGatesDriftClass,
    GraftReconcileGatesPeerRel, GraftReconcileGatesReconcileAction, GraftReconcileGatesRepoMode,
    GraftReconcileGatesScanOutcome, graft_reconcile_gates_decide_attestation_gate,
    graft_reconcile_gates_decide_main_drift, graft_reconcile_gates_decide_peer_reconcile,
    graft_reconcile_gates_decide_tree_scan_outcome,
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
    assert_eq!(proof["verified_cases"].as_u64().unwrap_or(0), 65);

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
