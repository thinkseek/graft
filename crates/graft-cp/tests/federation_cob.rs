mod common;

use base64::Engine;
use std::sync::Arc;

use graft_core::federation::{COBKind, FencingToken, FencingVerdict, KeyPair, SignedCOB};
use graft_core::wire::SpawnBundleIngestRequest;
use graft_cp::{ControlPlane, CpError, Store};

use common::MockDp;

/// Build a minimal valid spawn bundle request for one task/epoch.
fn spawn_req(task_id: &str, lease_epoch: u64) -> SpawnBundleIngestRequest {
    SpawnBundleIngestRequest {
        owner: "o".to_string(),
        name: "r".to_string(),
        task_id: task_id.to_string(),
        title: String::new(),
        target_branch: String::new(),
        base_oid: "b".repeat(40),
        head_oid: "h".repeat(40),
        bundle_sha256: "a".repeat(64),
        bundle_base64: base64::engine::general_purpose::STANDARD.encode(b"bundle-bytes"),
        authority: FencingToken {
            node_id: "node".to_string(),
            boot_id: "boot".to_string(),
            lease_epoch,
        },
        actor: String::new(),
        signed_change: None,
    }
}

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

    // A verified quorum failover advances the Spawn controller term past the
    // token's generation. Ordinary DP ref churn (`next_ref_epoch`) no longer
    // fences Spawn tasks; the failover term does.
    let term = store.advance_spawn_quorum_term("o", "r", 2).unwrap();
    assert_eq!(term, 2);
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

#[test]
fn spawn_bundle_ingest_survives_high_dp_ref_epoch_sequence() {
    // Invariant (a): PeerReconcile / land / shadow_sync churn has advanced
    // the DP ref-mutation sequence to 40. A fresh Spawn task reporting
    // lease_epoch 1 must still be accepted (HTTP 201 at the boundary).
    let (store, cp, _dp, dir) = harness();
    while store.current_ref_epoch("o", "r").unwrap() < 40 {
        store.next_ref_epoch("o", "r").unwrap();
    }
    assert_eq!(store.current_ref_epoch("o", "r").unwrap(), 40);
    assert_eq!(store.spawn_fencing_floor("o", "r", "task-1709").unwrap(), 0);

    let resp = cp
        .ingest_spawn_bundle("o", "r", spawn_req("task-1709", 1))
        .unwrap();
    assert_eq!(resp.change.change_id, "spawn-task-1709");
    assert_eq!(resp.fencing_verdict, FencingVerdict::Accepted {});
    // The ingest consumes one DP sequence number for its own ref mutation.
    assert_eq!(store.current_ref_epoch("o", "r").unwrap(), 41);
    // And records the task's per-job high-water epoch.
    assert_eq!(store.spawn_fencing_floor("o", "r", "task-1709").unwrap(), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_bundle_ingest_per_task_epoch_fence_and_idempotent_replay() {
    // Invariant (b): task-1709 already accepted at lease_epoch 7; a stale
    // worker replaying 6 is fenced with StaleEpoch { 7, 6 }, while equal
    // (idempotent) and higher replays succeed.
    let (store, cp, _dp, dir) = harness();

    cp.ingest_spawn_bundle("o", "r", spawn_req("task-1709", 7))
        .unwrap();

    let err = cp
        .ingest_spawn_bundle("o", "r", spawn_req("task-1709", 6))
        .expect_err("lower replay must be rejected");
    match err.fencing_verdict() {
        Some(FencingVerdict::StaleEpoch {
            current_epoch,
            reported_epoch,
        }) => {
            assert_eq!(*current_epoch, 7);
            assert_eq!(*reported_epoch, 6);
        }
        other => panic!("expected StaleEpoch verdict, got {other:?}"),
    }

    // Same epoch replay is idempotent.
    let same = cp
        .ingest_spawn_bundle("o", "r", spawn_req("task-1709", 7))
        .unwrap();
    assert_eq!(same.fencing_verdict, FencingVerdict::Accepted {});

    // Higher epoch advances the per-task high-water mark.
    cp.ingest_spawn_bundle("o", "r", spawn_req("task-1709", 8))
        .unwrap();
    assert_eq!(store.spawn_fencing_floor("o", "r", "task-1709").unwrap(), 8);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_quorum_term_fences_old_controller_tokens() {
    // Invariant (c): a verified quorum failover advanced spawn_quorum_term
    // to 2. An old partitioned controller reporting lease_epoch 1 for a brand
    // new task is fenced with StaleEpoch { 2, 1 }; epoch 2 is accepted.
    let (store, cp, _dp, dir) = harness();
    assert_eq!(store.advance_spawn_quorum_term("o", "r", 2).unwrap(), 2);

    let err = cp
        .ingest_spawn_bundle("o", "r", spawn_req("task-new", 1))
        .expect_err("old controller epoch must be fenced by quorum term");
    match err.fencing_verdict() {
        Some(FencingVerdict::StaleEpoch {
            current_epoch,
            reported_epoch,
        }) => {
            assert_eq!(*current_epoch, 2);
            assert_eq!(*reported_epoch, 1);
        }
        other => panic!("expected StaleEpoch verdict, got {other:?}"),
    }

    let resp = cp
        .ingest_spawn_bundle("o", "r", spawn_req("task-new", 2))
        .unwrap();
    assert_eq!(resp.fencing_verdict, FencingVerdict::Accepted {});

    // The term floor dominates a stale per-task mark as well.
    cp.ingest_spawn_bundle("o", "r", spawn_req("task-dominant", 5))
        .unwrap();
    store.advance_spawn_quorum_term("o", "r", 10).unwrap();
    let err = cp
        .ingest_spawn_bundle("o", "r", spawn_req("task-dominant", 7))
        .expect_err("quorum term must dominate per-task epoch");
    assert!(matches!(
        err.fencing_verdict(),
        Some(FencingVerdict::StaleEpoch {
            current_epoch: 10,
            reported_epoch: 7
        })
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_bundle_ingest_rejects_overlong_task_slug() {
    let (store, cp, dp, dir) = harness();
    let at_limit = "s".repeat(256);
    cp.ingest_spawn_bundle("o", "r", spawn_req(&at_limit, 1))
        .unwrap();

    let over_limit = "s".repeat(257);
    let err = cp
        .ingest_spawn_bundle("o", "r", spawn_req(&over_limit, 1))
        .expect_err("task slug over 256 bytes must be rejected");
    assert!(
        matches!(err, CpError::Invalid(_)),
        "unexpected error: {err:?}"
    );
    assert_eq!(store.spawn_fencing_floor("o", "r", &over_limit).unwrap(), 0);
    let ingest_calls = dp
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| *c == "ingest_bundle")
        .count();
    assert_eq!(ingest_calls, 1, "overlong slug must fail before DP ingest");
    let _ = std::fs::remove_dir_all(&dir);
}
