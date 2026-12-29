//! Exhaustive parity + proof-pin tests for the Cairn-verified push RBAC kernel
//! (`spec/cairn/push_rbac.ca`, `spec/cairn/push_rbac.proof.json`).

use std::path::PathBuf;

use graft_core::push_rbac_verified::{
    GraftPushRbacChangeIdClass, GraftPushRbacGraftRole, GraftPushRbacProtectedPathVerdict,
    GraftPushRbacRefUpdateVerdict, graft_push_rbac_decide_protected_path,
    graft_push_rbac_decide_ref_update, graft_push_rbac_is_change_id_reserved_for_hook,
    graft_push_rbac_role_at_least,
};
use sha2::{Digest, Sha256};

const ROLES: [GraftPushRbacGraftRole; 4] = [
    GraftPushRbacGraftRole::Read,
    GraftPushRbacGraftRole::Write,
    GraftPushRbacGraftRole::Maintainer,
    GraftPushRbacGraftRole::Admin,
];

const CHANGE_ID_CLASSES: [GraftPushRbacChangeIdClass; 3] = [
    GraftPushRbacChangeIdClass::Regular,
    GraftPushRbacChangeIdClass::SpawnPrefixed,
    GraftPushRbacChangeIdClass::ReservedOther,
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
fn cairn_push_rbac_proof_pins_source_and_generated_rust() {
    let root = workspace_root();
    let proof_raw =
        std::fs::read_to_string(root.join("spec/cairn/push_rbac.proof.json")).expect("proof");
    let proof: serde_json::Value = serde_json::from_str(&proof_raw).expect("parse proof json");
    assert_eq!(proof["schema"], "cairn.proof.v1");
    assert_eq!(proof["extern_policy"], "require_real");
    assert_eq!(proof["sources"][0]["path"], "push_rbac.ca");
    assert_eq!(proof["verified_cases"].as_u64().unwrap_or(0), 76);
    assert_eq!(proof["emitted_targets"], serde_json::json!(["rust"]));

    let ca_bytes = std::fs::read(root.join("spec/cairn/push_rbac.ca")).expect("read .ca");
    let want_ca = proof["sources"][0]["sha256"]
        .as_str()
        .expect("source sha256");
    assert_eq!(
        sha256_hex(&ca_bytes),
        want_ca,
        "spec/cairn/push_rbac.ca drifted from spec/cairn/push_rbac.proof.json"
    );

    let rs_bytes = std::fs::read(root.join("crates/graft-core/src/push_rbac_verified.rs"))
        .expect("read generated rust");
    let want_rs = proof["rust_sha256"].as_str().expect("rust_sha256");
    assert_eq!(
        sha256_hex(&rs_bytes),
        want_rs,
        "crates/graft-core/src/push_rbac_verified.rs drifted from push_rbac.proof.json"
    );
}

fn expected_role_at_least(
    caller: GraftPushRbacGraftRole,
    required: GraftPushRbacGraftRole,
) -> bool {
    let rank = |r: GraftPushRbacGraftRole| match r {
        GraftPushRbacGraftRole::Read => 0,
        GraftPushRbacGraftRole::Write => 1,
        GraftPushRbacGraftRole::Maintainer => 2,
        GraftPushRbacGraftRole::Admin => 3,
    };
    rank(caller) >= rank(required)
}

#[test]
fn role_at_least_is_exhaustively_ordered() {
    for caller in ROLES {
        for required in ROLES {
            assert_eq!(
                graft_push_rbac_role_at_least(caller, required),
                expected_role_at_least(caller, required),
                "role_at_least({caller:?}, {required:?})"
            );
        }
    }
    for role in ROLES {
        assert!(graft_push_rbac_role_at_least(
            role,
            GraftPushRbacGraftRole::Read
        ));
        assert!(graft_push_rbac_role_at_least(role, role));
    }
    assert!(graft_push_rbac_role_at_least(
        GraftPushRbacGraftRole::Admin,
        GraftPushRbacGraftRole::Maintainer
    ));
    assert!(!graft_push_rbac_role_at_least(
        GraftPushRbacGraftRole::Write,
        GraftPushRbacGraftRole::Maintainer
    ));
}

fn expected_ref_update(
    caller: GraftPushRbacGraftRole,
    is_default_ref: bool,
    is_delete: bool,
    is_force: bool,
) -> GraftPushRbacRefUpdateVerdict {
    match caller {
        GraftPushRbacGraftRole::Read => GraftPushRbacRefUpdateVerdict::DenyInsufficientRole,
        GraftPushRbacGraftRole::Write => {
            if is_delete {
                GraftPushRbacRefUpdateVerdict::DenyDeleteRequiresMaintainer
            } else if is_default_ref || is_force {
                GraftPushRbacRefUpdateVerdict::DenyProtectedDefaultOrForce
            } else {
                GraftPushRbacRefUpdateVerdict::Allow
            }
        }
        GraftPushRbacGraftRole::Maintainer | GraftPushRbacGraftRole::Admin => {
            GraftPushRbacRefUpdateVerdict::Allow
        }
    }
}

#[test]
fn decide_ref_update_is_exhaustive_over_all_booleans_and_roles() {
    let mut count = 0usize;
    for caller in ROLES {
        for is_default_ref in [false, true] {
            for is_delete in [false, true] {
                for is_force in [false, true] {
                    let got = graft_push_rbac_decide_ref_update(
                        caller,
                        is_default_ref,
                        is_delete,
                        is_force,
                    );
                    let want = expected_ref_update(caller, is_default_ref, is_delete, is_force);
                    assert_eq!(
                        got, want,
                        "decide_ref_update({caller:?}, {is_default_ref}, {is_delete}, {is_force})"
                    );
                    // Stated invariants from the spec.
                    if caller == GraftPushRbacGraftRole::Read {
                        assert_eq!(got, GraftPushRbacRefUpdateVerdict::DenyInsufficientRole);
                    }
                    if caller == GraftPushRbacGraftRole::Write && is_delete {
                        assert_eq!(
                            got,
                            GraftPushRbacRefUpdateVerdict::DenyDeleteRequiresMaintainer
                        );
                    }
                    if caller == GraftPushRbacGraftRole::Write
                        && !is_delete
                        && (is_default_ref || is_force)
                    {
                        assert_eq!(
                            got,
                            GraftPushRbacRefUpdateVerdict::DenyProtectedDefaultOrForce
                        );
                    }
                    if matches!(
                        caller,
                        GraftPushRbacGraftRole::Maintainer | GraftPushRbacGraftRole::Admin
                    ) {
                        assert_eq!(got, GraftPushRbacRefUpdateVerdict::Allow);
                    }
                    count += 1;
                }
            }
        }
    }
    assert_eq!(count, 4 * 2 * 2 * 2);
}

fn expected_reserved(caller: GraftPushRbacGraftRole, kind: GraftPushRbacChangeIdClass) -> bool {
    match kind {
        GraftPushRbacChangeIdClass::Regular => false,
        GraftPushRbacChangeIdClass::ReservedOther => true,
        GraftPushRbacChangeIdClass::SpawnPrefixed => !matches!(
            caller,
            GraftPushRbacGraftRole::Maintainer | GraftPushRbacGraftRole::Admin
        ),
    }
}

#[test]
fn is_change_id_reserved_for_hook_is_exhaustive_over_roles_and_classes() {
    let mut count = 0usize;
    for caller in ROLES {
        for kind in CHANGE_ID_CLASSES {
            let got = graft_push_rbac_is_change_id_reserved_for_hook(caller, kind);
            assert_eq!(
                got,
                expected_reserved(caller, kind),
                "is_change_id_reserved_for_hook({caller:?}, {kind:?})"
            );
            if kind == GraftPushRbacChangeIdClass::Regular {
                assert!(!got);
            }
            if kind == GraftPushRbacChangeIdClass::ReservedOther {
                assert!(got, "ReservedOther must stay reserved for {caller:?}");
            }
            if kind == GraftPushRbacChangeIdClass::SpawnPrefixed {
                let allowed = matches!(
                    caller,
                    GraftPushRbacGraftRole::Maintainer | GraftPushRbacGraftRole::Admin
                );
                assert_eq!(got, !allowed, "spawn-* bridge contract for {caller:?}");
            }
            count += 1;
        }
    }
    assert_eq!(count, 4 * 3);
}

fn expected_protected(
    has_protected_paths: bool,
    caller: GraftPushRbacGraftRole,
    has_approval_token: bool,
) -> GraftPushRbacProtectedPathVerdict {
    if !has_protected_paths {
        return GraftPushRbacProtectedPathVerdict::Allow;
    }
    if matches!(
        caller,
        GraftPushRbacGraftRole::Maintainer | GraftPushRbacGraftRole::Admin
    ) || has_approval_token
    {
        return GraftPushRbacProtectedPathVerdict::Allow;
    }
    GraftPushRbacProtectedPathVerdict::RejectProtectedUnauthorized
}

#[test]
fn decide_protected_path_is_exhaustive_over_all_inputs() {
    let mut count = 0usize;
    for has_protected_paths in [false, true] {
        for caller in ROLES {
            for has_approval_token in [false, true] {
                let got = graft_push_rbac_decide_protected_path(
                    has_protected_paths,
                    caller,
                    has_approval_token,
                );
                let want = expected_protected(has_protected_paths, caller, has_approval_token);
                assert_eq!(
                    got, want,
                    "decide_protected_path({has_protected_paths}, {caller:?}, {has_approval_token})"
                );
                if !has_protected_paths {
                    assert_eq!(got, GraftPushRbacProtectedPathVerdict::Allow);
                }
                if has_protected_paths
                    && (matches!(
                        caller,
                        GraftPushRbacGraftRole::Maintainer | GraftPushRbacGraftRole::Admin
                    ) || has_approval_token)
                {
                    assert_eq!(got, GraftPushRbacProtectedPathVerdict::Allow);
                }
                if has_protected_paths
                    && matches!(
                        caller,
                        GraftPushRbacGraftRole::Read | GraftPushRbacGraftRole::Write
                    )
                    && !has_approval_token
                {
                    assert_eq!(
                        got,
                        GraftPushRbacProtectedPathVerdict::RejectProtectedUnauthorized
                    );
                }
                count += 1;
            }
        }
    }
    assert_eq!(count, 2 * 4 * 2);
}
