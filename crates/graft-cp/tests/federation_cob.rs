mod common;

use base64::Engine;
use std::sync::Arc;

use graft_core::federation::{COBKind, FencingToken, KeyPair, SignedCOB};
use graft_core::wire::SpawnBundleIngestRequest;
use graft_cp::{ControlPlane, CpError, Store};

use common::MockDp;

fn harness() -> (Arc<Store>, ControlPlane, Arc<MockDp>, std::path::PathBuf) {
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "graft-cp-fed-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let store = Arc::new(Store::open(&dir).unwrap());
    let dp = MockDp::new();
    let cp = ControlPlane::new(store.clone(), dp.clone(), "", "control-plane");
    cp.create_repo(graft_core::model::RepoConfig::new("o", "r", None))
        .unwrap();
    (store, cp, dp, dir)
}

#[test]
fn signed_change_cob_verifies_and_projects() {
    let (store, cp, _dp, dir) = harness();
    let kp = KeyPair::from_seed([9u8; 32]).unwrap();

    let change = graft_cp::controlplane::zero_change();
    let payload = serde_json::to_value(change).unwrap();
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "cob-change-1".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "agent-1".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload,
        signature: String::new(),
    };
    cob.sign(&kp).unwrap();

    let written = cp.record_signed_cob("o", "r", cob.clone()).unwrap();
    assert!(written.ref_name.starts_with("refs/graft/cob/change/"));

    let changes = store.list_changes("o", "r", None).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].author.agent_id, "agent-1");

    // A tampered COB is rejected.
    let mut bad = cob.clone();
    bad.id = "cob-change-2".to_string();
    let err = cp.record_signed_cob("o", "r", bad).unwrap_err();
    assert!(matches!(err, CpError::Federation(_)));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_bundle_ingest_accepts_and_rejects_stale_epoch() {
    let (store, cp, _dp, dir) = harness();

    let req = SpawnBundleIngestRequest {
        owner: "o".to_string(),
        name: "r".to_string(),
        task_id: "task-7".to_string(),
        title: String::new(),
        target_branch: String::new(),
        base_oid: "b".repeat(40),
        head_oid: "h".repeat(40),
        bundle_sha256: "a".repeat(64),
        bundle_base64: base64::engine::general_purpose::STANDARD.encode(b"bundle-bytes"),
        authority: FencingToken {
            node_id: "node".to_string(),
            boot_id: "boot".to_string(),
            lease_epoch: 1,
        },
        actor: String::new(),
        signed_change: None,
    };
    let resp = cp.ingest_spawn_bundle("o", "r", req).unwrap();
    assert_eq!(resp.change.change_id, "spawn-task-7");
    assert_eq!(store.list_changes("o", "r", None).unwrap().len(), 1);

    // Advance the epoch past the token's generation.
    let epoch = store.next_ref_epoch("o", "r").unwrap();
    assert_eq!(epoch, 2);
    let stale = SpawnBundleIngestRequest {
        owner: "o".to_string(),
        name: "r".to_string(),
        task_id: "task-8".to_string(),
        title: String::new(),
        target_branch: String::new(),
        base_oid: String::new(),
        head_oid: String::new(),
        bundle_sha256: String::new(),
        bundle_base64: base64::engine::general_purpose::STANDARD.encode(b"x"),
        authority: FencingToken {
            node_id: "node".to_string(),
            boot_id: "boot".to_string(),
            lease_epoch: 1,
        },
        actor: String::new(),
        signed_change: None,
    };
    let err = cp
        .ingest_spawn_bundle("o", "r", stale)
        .expect_err("stale epoch must be rejected");
    assert!(err.fencing_verdict().is_some());

    let _ = std::fs::remove_dir_all(&dir);
}
