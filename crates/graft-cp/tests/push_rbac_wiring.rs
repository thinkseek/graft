//! Parity between `graft-cp` change-id classification and the Cairn-verified
//! `graft_core::push_rbac_verified` kernel.

use graft_core::model::Role;
use graft_core::push_rbac_verified::{
    GraftPushRbacChangeIdClass, GraftPushRbacGraftRole,
    graft_push_rbac_is_change_id_reserved_for_hook,
};
use graft_cp::controlplane::is_reserved_change_id_for_hook;

const ROLES: [(Role, GraftPushRbacGraftRole); 4] = [
    (Role::Read, GraftPushRbacGraftRole::Read),
    (Role::Write, GraftPushRbacGraftRole::Write),
    (Role::Maintainer, GraftPushRbacGraftRole::Maintainer),
    (Role::Admin, GraftPushRbacGraftRole::Admin),
];

fn classify(change_id: &str) -> GraftPushRbacChangeIdClass {
    if change_id.starts_with("spawn-") {
        GraftPushRbacChangeIdClass::SpawnPrefixed
    } else if ["gh-pr-", "peer-diverged-", "spawn-", "chg-"]
        .iter()
        .any(|p| change_id.starts_with(p))
    {
        GraftPushRbacChangeIdClass::ReservedOther
    } else {
        GraftPushRbacChangeIdClass::Regular
    }
}

#[test]
fn hook_change_id_guard_matches_verified_kernel_for_every_role() {
    for change_id in [
        "owned-1",
        "Igerrit123",
        "spawn-77",
        "spawn-",
        "gh-pr-1",
        "peer-diverged-1",
        "chg-1",
    ] {
        let kind = classify(change_id);
        for (role, cairn_role) in ROLES {
            assert_eq!(
                is_reserved_change_id_for_hook(change_id, role),
                graft_push_rbac_is_change_id_reserved_for_hook(cairn_role, kind),
                "change_id={change_id:?} role={role:?}"
            );
        }
    }
}
