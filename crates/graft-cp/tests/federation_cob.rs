mod common;

use base64::Engine;
use std::sync::Arc;

use graft_core::federation::{
    COBKind, FencingToken, FencingVerdict, KeyPair, QuorumCert, SignedCOB, fingerprint_hex,
};
use graft_core::wire::SpawnBundleIngestRequest;
use graft_cp::{ControlPlane, CpError, Store};
use sha2::Digest;

use common::MockDp;

fn spawn_req_bytes(task_id: &str, lease_epoch: u64, bytes: &[u8]) -> SpawnBundleIngestRequest {
    let sha = sha2::Sha256::digest(bytes);
    let hex: String = sha.iter().map(|b| format!("{b:02x}")).collect();
    SpawnBundleIngestRequest {
        owner: "o".to_string(),
        name: "r".to_string(),
        task_id: task_id.to_string(),
        title: String::new(),
        target_branch: String::new(),
        base_oid: "b".repeat(40),
        head_oid: "h".repeat(40),
        bundle_sha256: hex,
        bundle_base64: base64::engine::general_purpose::STANDARD.encode(bytes),
        authority: FencingToken {
            node_id: "node".to_string(),
            boot_id: "boot".to_string(),
            lease_epoch,
        },
        actor: String::new(),
        signed_change: None,
    }
}

/// Build a minimal valid spawn bundle request for one task/epoch.
fn spawn_req(task_id: &str, lease_epoch: u64) -> SpawnBundleIngestRequest {
    spawn_req_bytes(task_id, lease_epoch, b"bundle-bytes")
}

fn configure_delegates(dp: &std::sync::Arc<MockDp>, kp: &KeyPair, roles: &[&str]) {
    let cfg = serde_json::json!({
        "version": 1,
        "quorum": 1,
        "sequencer_pub_key": kp.pub_key_hex(),
        "delegates": [{
            "id": "d1",
            "pub_key": kp.pub_key_hex(),
            "roles": roles
        }]
    })
    .to_string();
    dp.read_blobs
        .lock()
        .unwrap()
        .insert(".graft/delegates.json".to_string(), cfg);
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
    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([9u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate", "attester"]);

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

    let req = spawn_req("task-7", 1);
    let resp = cp.ingest_spawn_bundle("o", "r", req).unwrap();
    assert_eq!(resp.change.change_id, "spawn-task-7");
    assert_eq!(store.list_changes("o", "r", None).unwrap().len(), 1);

    // A verified quorum failover advances the Spawn controller term past the
    // token's generation. Ordinary DP ref churn (`next_ref_epoch`) no longer
    // fences Spawn tasks; the failover term does.
    let term = store.advance_spawn_quorum_term("o", "r", 2).unwrap();
    assert_eq!(term, 2);
    let stale = spawn_req_bytes("task-8", 1, b"x");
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

#[test]
fn cob_projection_rejects_updates_to_terminal_changes() {
    use graft_core::model::ChangeStateKind;
    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([44u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate"]);

    let mut local = graft_cp::controlplane::zero_change();
    local.change_id = "terminal-1".into();
    local.title = "original title".into();
    local.source_ref = "refs/heads/local".into();
    local.target_branch = "main".into();
    local.head_oid = "1".repeat(40);
    local.state = ChangeStateKind::Merged;
    local.merged_commit_oid = "c".repeat(40);
    let saved = store.upsert_change("o", "r", local).unwrap();

    let mut incoming = graft_cp::controlplane::zero_change();
    incoming.change_id = "terminal-1".into();
    incoming.title = "rewritten".into();
    incoming.head_oid = "2".repeat(40);
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "terminal-1".to_string(),
        seq: 2,
        author_pub_key: String::new(),
        author_id: "delegate".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: serde_json::to_value(incoming).unwrap(),
        signature: String::new(),
    };
    cob.sign(&kp).unwrap();
    let err = cp
        .record_signed_cob("o", "r", cob)
        .expect_err("COB update to a Merged change must be rejected");
    assert!(matches!(err, CpError::Federation(_)), "unexpected: {err:?}");
    let after = store.get_change("o", "r", saved.number).unwrap();
    assert_eq!(after.state, ChangeStateKind::Merged);
    assert_eq!(after.title, "original title");
    assert_eq!(after.merged_commit_oid, "c".repeat(40));

    // Closed changes are equally immutable.
    let mut closed = graft_cp::controlplane::zero_change();
    closed.change_id = "terminal-2".into();
    closed.title = "closed original".into();
    closed.source_ref = "refs/heads/closed".into();
    closed.target_branch = "main".into();
    closed.head_oid = "3".repeat(40);
    closed.state = ChangeStateKind::Closed;
    let closed_saved = store.upsert_change("o", "r", closed).unwrap();
    let mut cob2 = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "terminal-2".to_string(),
        seq: 3,
        author_pub_key: String::new(),
        author_id: "delegate".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: serde_json::to_value(graft_cp::controlplane::zero_change()).unwrap(),
        signature: String::new(),
    };
    cob2.payload["change_id"] = serde_json::json!("terminal-2");
    cob2.payload["title"] = serde_json::json!("closed rewritten");
    cob2.sign(&kp).unwrap();
    let err = cp
        .record_signed_cob("o", "r", cob2)
        .expect_err("COB update to a Closed change must be rejected");
    assert!(matches!(err, CpError::Federation(_)), "unexpected: {err:?}");
    let after_closed = store.get_change("o", "r", closed_saved.number).unwrap();
    assert_eq!(after_closed.state, ChangeStateKind::Closed);
    assert_eq!(after_closed.title, "closed original");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn change_cob_requires_trust_root_and_delegate_authorization() {
    let (_store, cp, dp, dir) = harness();
    let payload = serde_json::to_value(graft_cp::controlplane::zero_change()).unwrap();
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "cob-untrusted-1".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "agent-1".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: payload.clone(),
        signature: String::new(),
    };
    let rogue = KeyPair::from_seed([7u8; 32]).unwrap();
    cob.sign(&rogue).unwrap();
    // No delegates configured -> untrusted/self-signed Change COB rejected.
    assert!(cp.record_signed_cob("o", "r", cob.clone()).is_err());

    // Configure a trusted delegate; rogue signer must still be rejected.
    let trusted = KeyPair::from_seed([8u8; 32]).unwrap();
    configure_delegates(&dp, &trusted, &["delegate", "attester"]);
    assert!(cp.record_signed_cob("o", "r", cob).is_err());

    let mut good = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "cob-trusted-1".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "agent-2".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload,
        signature: String::new(),
    };
    good.sign(&trusted).unwrap();
    cp.record_signed_cob("o", "r", good).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn change_cob_projection_preserves_server_managed_fields() {
    let (store, cp, dp, dir) = harness();
    let trusted = KeyPair::from_seed([11u8; 32]).unwrap();
    configure_delegates(&dp, &trusted, &["delegate"]);

    let mut local = graft_cp::controlplane::zero_change();
    local.change_id = "cob-preserve-1".into();
    local.title = "local title".into();
    local.source_ref = "refs/heads/local".into();
    local.target_branch = "main".into();
    local.head_oid = "1".repeat(40);
    local.author = graft_core::model::Principal {
        kind: graft_core::model::PrincipalKind::Human,
        login: "local-owner".into(),
        ..graft_cp::controlplane::zero_principal()
    };
    local.train_position = 3;
    local.speculative_tree_oid = "t".repeat(40);
    local.speculative_commit_oid = "c".repeat(40);
    local.train_evicted_head_oid = "e".repeat(40);
    let saved = store.upsert_change("o", "r", local).unwrap();

    let mut forged = graft_cp::controlplane::zero_change();
    forged.change_id = "cob-preserve-1".into();
    forged.number = 999;
    forged.title = "updated title".into();
    forged.source_ref = "refs/heads/updated".into();
    forged.target_branch = "main".into();
    forged.head_oid = "2".repeat(40);
    forged.state = graft_core::model::ChangeStateKind::Merged;
    forged.merged_commit_oid = "9".repeat(40);
    forged.author = graft_core::model::Principal {
        kind: graft_core::model::PrincipalKind::Human,
        login: "attacker".into(),
        ..graft_cp::controlplane::zero_principal()
    };
    forged.train_position = 77;
    forged.speculative_tree_oid = "x".repeat(40);
    forged.speculative_commit_oid = "y".repeat(40);
    forged.train_evicted_head_oid = "z".repeat(40);
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "cob-preserve-1".to_string(),
        seq: 2,
        author_pub_key: String::new(),
        author_id: "delegate".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: serde_json::to_value(forged).unwrap(),
        signature: String::new(),
    };
    cob.sign(&trusted).unwrap();
    cp.record_signed_cob("o", "r", cob).unwrap();

    let after = store.get_change("o", "r", saved.number).unwrap();
    assert_eq!(after.number, saved.number);
    assert_eq!(after.state, graft_core::model::ChangeStateKind::Open);
    assert_eq!(after.author.login, "local-owner");
    assert!(after.merged_commit_oid.is_empty());
    assert_eq!(after.train_position, 3);
    assert_eq!(after.speculative_tree_oid, "t".repeat(40));
    assert_eq!(after.speculative_commit_oid, "c".repeat(40));
    assert_eq!(after.train_evicted_head_oid, "e".repeat(40));
    assert_eq!(after.title, "updated title");
    assert_eq!(after.head_oid, "2".repeat(40));

    // Projection errors are propagated (no silent success).
    let mut broken = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "cob-broken".to_string(),
        seq: 3,
        author_pub_key: String::new(),
        author_id: "delegate".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: serde_json::json!({"title": 123}),
        signature: String::new(),
    };
    broken.sign(&trusted).unwrap();
    assert!(cp.record_signed_cob("o", "r", broken).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failover_sequencer_persists_spawn_term_before_dp_apply_and_propagates_errors() {
    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([21u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate", "sequencer", "attester"]);
    let mut cert = QuorumCert {
        repo: "o/r".to_string(),
        term: 5,
        node_id: "node-1".to_string(),
        boot_id: "boot-1".to_string(),
        leader_pub_key: kp.pub_key_hex(),
        issued_at: graft_core::model::Timestamp::now_utc(),
        signatures: std::collections::BTreeMap::new(),
    };
    cert.sign(&kp);
    *dp.fail_failover.lock().unwrap() = Some("injected dp failure".to_string());
    let err = cp.failover_sequencer("o", "r", cert.clone()).unwrap_err();
    assert!(matches!(err, CpError::Rpc(_)), "unexpected error: {err:?}");
    // CP fencing floor was durably advanced BEFORE the DP failure.
    assert_eq!(
        store.spawn_fencing_floor("o", "r", "fresh-task").unwrap(),
        5
    );
    assert!(dp.calls.lock().unwrap().iter().any(|c| c == "failover"));

    // Retrying after the DP recovers succeeds and reconstructs state.
    *dp.fail_failover.lock().unwrap() = None;
    let (res, _rebuilt) = cp.failover_sequencer("o", "r", cert).unwrap();
    assert_eq!(res.persisted_term, 7);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_bundle_conflicting_equal_epoch_replay_rejected() {
    let (_store, cp, _dp, dir) = harness();
    cp.ingest_spawn_bundle("o", "r", spawn_req_bytes("task-eq", 5, b"bundle-a"))
        .unwrap();
    // Exact same bundle at same epoch is an idempotent replay.
    let replay = cp
        .ingest_spawn_bundle("o", "r", spawn_req_bytes("task-eq", 5, b"bundle-a"))
        .unwrap();
    assert_eq!(replay.fencing_verdict, FencingVerdict::Accepted {});
    // Same epoch with different bundle content is rejected.
    let err = cp
        .ingest_spawn_bundle("o", "r", spawn_req_bytes("task-eq", 5, b"bundle-b"))
        .expect_err("conflicting equal-epoch replay must be rejected");
    assert!(err.fencing_verdict().is_some(), "unexpected error: {err:?}");
    // Stale lower epoch with identical bytes remains rejected.
    let stale = cp
        .ingest_spawn_bundle("o", "r", spawn_req_bytes("task-eq", 4, b"bundle-a"))
        .expect_err("stale replay must be rejected");
    assert!(stale.fencing_verdict().is_some());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn change_cob_author_is_derived_from_verified_signature_never_payload() {
    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([41u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate"]);

    let mut forged = graft_cp::controlplane::zero_change();
    forged.change_id = "cob-author-1".into();
    forged.title = "author spoof".into();
    forged.source_ref = "refs/heads/spoof".into();
    forged.author = graft_core::model::Principal {
        kind: graft_core::model::PrincipalKind::Human,
        login: "attacker".into(),
        role: Some(graft_core::model::Role::Admin),
        ..graft_cp::controlplane::zero_principal()
    };
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Change,
        repo: "o/r".to_string(),
        id: "cob-author-1".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "verified-agent".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: serde_json::to_value(forged).unwrap(),
        signature: String::new(),
    };
    cob.sign(&kp).unwrap();
    cp.record_signed_cob("o", "r", cob.clone()).unwrap();

    let changes = store.list_changes("o", "r", None).unwrap();
    assert_eq!(changes.len(), 1);
    let author = &changes[0].author;
    assert_eq!(author.login, fingerprint_hex(&cob.author_pub_key));
    assert_eq!(author.login, fingerprint_hex(&kp.pub_key_hex()));
    assert_eq!(author.agent_id, "verified-agent");
    assert_eq!(author.kind, graft_core::model::PrincipalKind::Agent);
    assert!(author.role.is_none(), "payload role must never be trusted");
    assert_ne!(author.login, "attacker");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn projected_cob_rejects_unsupported_kinds_and_unsafe_ids() {
    let (_store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([42u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate", "attester"]);

    for kind in [COBKind::Review, COBKind::QuorumCert] {
        let mut cob = SignedCOB {
            version: 1,
            kind,
            repo: "o/r".to_string(),
            id: format!("unsupported-{}", kind.as_str()),
            seq: 1,
            author_pub_key: String::new(),
            author_id: "delegate".to_string(),
            timestamp: graft_core::model::Timestamp::now_utc(),
            payload: serde_json::json!({"note": "not projectable"}),
            signature: String::new(),
        };
        cob.sign(&kp).unwrap();
        let before = dp
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == "write_cob")
            .count();
        let err = cp.record_signed_cob("o", "r", cob).unwrap_err();
        assert!(
            matches!(err, CpError::Federation(_)),
            "unsupported kind must fail closed: {err:?}"
        );
        let after = dp
            .calls
            .lock()
            .unwrap()
            .iter()
            .filter(|c| *c == "write_cob")
            .count();
        assert_eq!(after, before, "rejected COB must not reach DP write_cob");
    }

    for bad_id in ["../evil", "a/b", ".hidden", "a..b", "x.lock"] {
        let mut cob = SignedCOB {
            version: 1,
            kind: COBKind::Change,
            repo: "o/r".to_string(),
            id: bad_id.to_string(),
            seq: 1,
            author_pub_key: String::new(),
            author_id: "delegate".to_string(),
            timestamp: graft_core::model::Timestamp::now_utc(),
            payload: serde_json::json!({"change_id": bad_id}),
            signature: String::new(),
        };
        cob.sign(&kp).unwrap();
        let err = cp.record_signed_cob("o", "r", cob).unwrap_err();
        assert!(
            matches!(err, CpError::Federation(_)),
            "unsafe COB id {bad_id:?} must be rejected: {err:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_bundle_ingest_rejects_unsafe_task_slugs_before_state_or_dp_mutation() {
    let (store, cp, dp, dir) = harness();
    for bad in [
        "a/b",
        "../x",
        ".hidden",
        "a..b",
        "bad slug",
        "trailing.",
        "colon:slug",
        "semi;slug",
    ] {
        let err = cp
            .ingest_spawn_bundle("o", "r", spawn_req(bad, 1))
            .expect_err("unsafe task slug must be rejected");
        assert!(
            matches!(err, CpError::Invalid(_)),
            "slug {bad:?} should be Invalid, got {err:?}"
        );
        assert_eq!(store.spawn_fencing_floor("o", "r", bad).unwrap(), 0);
        assert!(
            store.list_changes("o", "r", None).unwrap().is_empty(),
            "invalid slug {bad:?} must not create a change"
        );
    }
    let ingest_calls = dp
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| *c == "ingest_bundle")
        .count();
    assert_eq!(ingest_calls, 0, "invalid slugs must fail before DP ingest");
    // A safe dotted slug still works.
    cp.ingest_spawn_bundle("o", "r", spawn_req("task-1.2_ok", 1))
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn reconstruct_restores_verified_archived_quorum_term_and_ref_epoch() {
    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([51u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate", "sequencer", "attester"]);
    let mk_cert = |signer: &KeyPair, term: u64| {
        let mut c = QuorumCert {
            repo: "o/r".to_string(),
            term,
            node_id: "node-1".to_string(),
            boot_id: "boot-1".to_string(),
            leader_pub_key: signer.pub_key_hex(),
            issued_at: graft_core::model::Timestamp::now_utc(),
            signatures: std::collections::BTreeMap::new(),
        };
        c.sign(signer);
        c
    };
    let good = mk_cert(&kp, 5);
    let good_oid = "5".repeat(40);
    dp.git_blobs
        .lock()
        .unwrap()
        .insert(good_oid.clone(), serde_json::to_vec(&good).unwrap());
    dp.extra_refs.lock().unwrap().push(graft_core::wire::Ref {
        name: "refs/graft/cob/quorum_cert/term-5".to_string(),
        oid: good_oid,
    });

    // A rogue-signed higher term must be ignored by trusted-delegate verification.
    let rogue = KeyPair::from_seed([52u8; 32]).unwrap();
    let bad = mk_cert(&rogue, 9);
    let bad_oid = "9".repeat(40);
    dp.git_blobs
        .lock()
        .unwrap()
        .insert(bad_oid.clone(), serde_json::to_vec(&bad).unwrap());
    dp.extra_refs.lock().unwrap().push(graft_core::wire::Ref {
        name: "refs/graft/cob/quorum_cert/term-9".to_string(),
        oid: bad_oid,
    });

    assert_eq!(store.spawn_fencing_floor("o", "r", "fresh").unwrap(), 0);
    assert_eq!(store.current_ref_epoch("o", "r").unwrap(), 1);
    cp.reconstruct_from_cobs("o", "r").unwrap();
    assert_eq!(store.spawn_fencing_floor("o", "r", "fresh").unwrap(), 5);
    assert_eq!(store.current_ref_epoch("o", "r").unwrap(), 5);
    // Restored spawn quorum term actively fences stale task epochs.
    assert!(
        cp.ingest_spawn_bundle("o", "r", spawn_req("task-after-dr", 4))
            .expect_err("epoch 4 must be stale after term 5 restore")
            .fencing_verdict()
            .is_some()
    );
    cp.ingest_spawn_bundle("o", "r", spawn_req("task-after-dr", 5))
        .unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failover_stale_epoch_syncs_cp_spawn_term_to_dp_persisted_term() {
    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([61u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate", "sequencer", "attester"]);
    let mut cert = QuorumCert {
        repo: "o/r".to_string(),
        term: 3,
        node_id: "node-1".to_string(),
        boot_id: "boot-1".to_string(),
        leader_pub_key: kp.pub_key_hex(),
        issued_at: graft_core::model::Timestamp::now_utc(),
        signatures: std::collections::BTreeMap::new(),
    };
    cert.sign(&kp);
    *dp.failover_stale.lock().unwrap() = Some("failover term 3 <= current persisted 9".to_string());
    let err = cp.failover_sequencer("o", "r", cert).unwrap_err();
    assert!(
        matches!(
            err,
            CpError::Rpc(graft_core::traits::RpcError::StaleEpoch(_))
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        store.spawn_fencing_floor("o", "r", "fresh").unwrap(),
        9,
        "CP spawn_quorum_term must advance to DP persisted term"
    );
    assert!(
        store.current_ref_epoch("o", "r").unwrap() >= 9,
        "CP ref_epoch must not trail DP persisted failover term"
    );
    assert!(
        cp.ingest_spawn_bundle("o", "r", spawn_req("task-stale", 8))
            .expect_err("epoch 8 must be fenced by synced term 9")
            .fencing_verdict()
            .is_some()
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failover_stale_epoch_parses_split_http_wrapped_409_json() {
    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([71u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate", "sequencer", "attester"]);
    let mut cert = QuorumCert {
        repo: "o/r".to_string(),
        term: 3,
        node_id: "node-1".to_string(),
        boot_id: "boot-1".to_string(),
        leader_pub_key: kp.pub_key_hex(),
        issued_at: graft_core::model::Timestamp::now_utc(),
        signatures: std::collections::BTreeMap::new(),
    };
    cert.sign(&kp);
    // Exact shape produced by RemoteDataPlaneClient before JSON unwrapping:
    // `/path: HTTP 409: {"error":"stale fencing epoch: ... persisted 9"}`.
    *dp.failover_stale.lock().unwrap() = Some(
        "/internal/dp/federation/failover: HTTP 409: {\"error\":\"stale fencing epoch: failover term 3 <= current persisted 9\"}"
            .to_string(),
    );
    let err = cp.failover_sequencer("o", "r", cert.clone()).unwrap_err();
    assert!(
        matches!(
            err,
            CpError::Rpc(graft_core::traits::RpcError::StaleEpoch(_))
        ),
        "unexpected error: {err:?}"
    );
    assert_eq!(
        store.spawn_fencing_floor("o", "r", "fresh").unwrap(),
        9,
        "CP spawn_quorum_term must parse persisted term past JSON quotes/braces"
    );
    assert!(
        store.current_ref_epoch("o", "r").unwrap() >= 9,
        "CP ref_epoch must not trail DP persisted failover term"
    );
    // A clean (already-unwrapped) HTTP 409 error message parses identically.
    *dp.failover_stale.lock().unwrap() = Some(
        "/internal/dp/federation/failover: HTTP 409: stale fencing epoch: failover term 4 <= current persisted 11"
            .to_string(),
    );
    let mut cert2 = cert;
    cert2.term = 4;
    cert2.sign(&kp);
    let err = cp.failover_sequencer("o", "r", cert2).unwrap_err();
    assert!(matches!(
        err,
        CpError::Rpc(graft_core::traits::RpcError::StaleEpoch(_))
    ));
    assert_eq!(store.spawn_fencing_floor("o", "r", "fresh").unwrap(), 11);
    assert!(store.current_ref_epoch("o", "r").unwrap() >= 11);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn record_signed_cob_fails_closed_on_dp_error_loading_delegates() {
    let (_store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([81u8; 32]).unwrap();
    configure_delegates(&dp, &kp, &["delegate", "attester"]);

    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Attestation,
        repo: "o/r".to_string(),
        id: "cob-att-dp-err".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "attester".to_string(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: serde_json::json!({
            "check_id": "ci",
            "head_oid": "a".repeat(40),
            "base_oid": "b".repeat(40),
            "verdict": "pass",
            "policy_hash": ""
        }),
        signature: String::new(),
    };
    cob.sign(&kp).unwrap();

    *dp.fail_resolve_ref.lock().unwrap() = Some("dp gateway down".to_string());
    let err = cp.record_signed_cob("o", "r", cob.clone()).unwrap_err();
    assert!(
        matches!(
            err,
            CpError::Rpc(graft_core::traits::RpcError::BadGateway(_))
        ),
        "resolve_ref failure must fail closed with CpError::Rpc, got {err:?}"
    );
    *dp.fail_resolve_ref.lock().unwrap() = None;

    *dp.resolve_ref_oid_override.lock().unwrap() = Some(String::new());
    let err = cp.record_signed_cob("o", "r", cob.clone()).unwrap_err();
    assert!(
        matches!(
            err,
            CpError::Rpc(graft_core::traits::RpcError::BadGateway(_))
        ),
        "found=true with empty oid must fail closed, got {err:?}"
    );
    *dp.resolve_ref_oid_override.lock().unwrap() = None;

    *dp.fail_read_blob.lock().unwrap() = Some("dp read_blob failed".to_string());
    let err = cp.record_signed_cob("o", "r", cob).unwrap_err();
    assert!(
        matches!(err, CpError::Rpc(graft_core::traits::RpcError::Internal(_))),
        "read_blob failure must fail closed with CpError::Rpc, got {err:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn self_signed_attestation_cob_fails_closed_and_created_by_is_signature_bound() {
    use graft_core::model::{Attestation, AttestationVerdictKind};

    let (store, cp, dp, dir) = harness();
    let kp = KeyPair::from_seed([81u8; 32]).unwrap();
    let head = "h".repeat(40);
    let forged = Attestation {
        id: "att-spoof-1".into(),
        check_id: "unit".into(),
        base_oid: "b".repeat(40),
        head_oid: head.clone(),
        policy_hash: String::new(),
        verdict: AttestationVerdictKind::Pass,
        base_also_failed: false,
        duration_ms: 0,
        summary: String::new(),
        artifact_digest: String::new(),
        created_by: "spoofed-admin".into(),
        recorded_at: graft_core::model::Timestamp::now_utc(),
    };
    let mut cob = SignedCOB {
        version: 1,
        kind: COBKind::Attestation,
        repo: "o/r".to_string(),
        id: "att-cob-1".to_string(),
        seq: 1,
        author_pub_key: String::new(),
        author_id: "attacker".into(),
        timestamp: graft_core::model::Timestamp::now_utc(),
        payload: serde_json::to_value(&forged).unwrap(),
        signature: String::new(),
    };
    cob.sign(&kp).unwrap();

    // No .graft/delegates.json trust root: self-signed attestation fails closed.
    let err = cp
        .record_signed_cob("o", "r", cob.clone())
        .expect_err("self-signed attestation COB without delegates must be rejected");
    assert!(matches!(err, CpError::Federation(_)), "unexpected: {err:?}");
    assert!(
        store
            .list_attestations("o", "r", &head, "")
            .unwrap()
            .is_empty()
    );

    // Delegates configured but the signer lacks the attester role: rejected.
    configure_delegates(&dp, &kp, &["sequencer"]);
    let err = cp
        .record_signed_cob("o", "r", cob.clone())
        .expect_err("non-attester delegate must not project an attestation COB");
    assert!(matches!(err, CpError::Federation(_)), "unexpected: {err:?}");
    assert!(
        store
            .list_attestations("o", "r", &head, "")
            .unwrap()
            .is_empty()
    );

    // Authorized attester delegate: accepted; payload created_by is ignored.
    configure_delegates(&dp, &kp, &["attester"]);
    cp.record_signed_cob("o", "r", cob.clone()).unwrap();
    let atts = store.list_attestations("o", "r", &head, "").unwrap();
    assert_eq!(atts.len(), 1);
    assert_eq!(atts[0].created_by, fingerprint_hex(&cob.author_pub_key));
    assert_eq!(atts[0].created_by, fingerprint_hex(&kp.pub_key_hex()));
    assert_ne!(atts[0].created_by, "spoofed-admin");

    // DP delegate-read errors must propagate instead of degrading to
    // `has_delegates = false` (which previously allowed the COB gate bypass).
    *dp.fail_read_blob.lock().unwrap() = Some("dp read_blob unavailable".into());
    let mut cob2 = cob.clone();
    cob2.id = "att-cob-2".to_string();
    cob2.sign(&kp).unwrap();
    let err = cp
        .record_signed_cob("o", "r", cob2)
        .expect_err("DP delegate read error must fail closed");
    assert!(matches!(err, CpError::Rpc(_)), "unexpected error: {err:?}");

    *dp.fail_read_blob.lock().unwrap() = None;
    *dp.fail_resolve_ref.lock().unwrap() = Some("dp resolve_ref unavailable".into());
    let mut cob3 = cob;
    cob3.id = "att-cob-3".to_string();
    cob3.sign(&kp).unwrap();
    let err = cp
        .record_signed_cob("o", "r", cob3)
        .expect_err("DP base resolve error must propagate");
    assert!(matches!(err, CpError::Rpc(_)), "unexpected error: {err:?}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_bundle_ingest_carries_cas_expectation_and_rolls_back_failed_fencing() {
    let (store, cp, dp, dir) = harness();
    cp.ingest_spawn_bundle("o", "r", spawn_req_bytes("task-cas", 3, b"bundle-a"))
        .unwrap();
    {
        let reqs = dp.ingest_bundle_requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert!(
            !reqs[0].expected_old_oid.is_empty(),
            "DP ingest must carry an expected_old_oid CAS guard"
        );
    }
    // Equal-epoch conflicting replay is rejected before reaching the DP.
    let calls_before = dp
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| *c == "ingest_bundle")
        .count();
    let err = cp
        .ingest_spawn_bundle("o", "r", spawn_req_bytes("task-cas", 3, b"bundle-b"))
        .expect_err("conflicting same-epoch replay must be rejected");
    assert!(err.fencing_verdict().is_some());
    let calls_after = dp
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|c| *c == "ingest_bundle")
        .count();
    assert_eq!(calls_before, calls_after);

    // A failed DP ingest rolls back the pre-persisted fencing watermark.
    *dp.fail_ingest_bundle.lock().unwrap() = Some("dp scan failed".into());
    let err = cp
        .ingest_spawn_bundle("o", "r", spawn_req_bytes("task-rollback", 4, b"bundle-c"))
        .expect_err("DP failure must surface");
    assert!(matches!(err, CpError::Rpc(_)), "unexpected: {err:?}");
    assert_eq!(
        store
            .spawn_fencing_floor("o", "r", "task-rollback")
            .unwrap(),
        0,
        "failed DP ingest must not poison the fencing floor"
    );
    *dp.fail_ingest_bundle.lock().unwrap() = None;
    cp.ingest_spawn_bundle("o", "r", spawn_req_bytes("task-rollback", 4, b"bundle-c"))
        .unwrap();
    assert_eq!(
        store
            .spawn_fencing_floor("o", "r", "task-rollback")
            .unwrap(),
        4
    );

    let _ = std::fs::remove_dir_all(&dir);
}
