//! Mandatory compatibility test: open a **read-only copy** of the live N252
//! Go state file and verify `Store::open` deserializes every record with zero
//! errors and matching counts. The source file is never mutated.

use std::fs;
use std::path::PathBuf;

use graft_cp::store::Store;

const LIVE_STATE: &str = "/data01/graft/data/cp-state/nwverse/persona.json";

fn copy_live_state_to_temp() -> PathBuf {
    let src = PathBuf::from(LIVE_STATE);
    assert!(
        src.exists(),
        "live Go state file must exist at {LIVE_STATE} (N252 host)"
    );
    let raw = fs::read(&src).expect("read live state");
    // Derive expected counts straight from the source JSON (the live service
    // may append records between runs).
    let value: serde_json::Value = serde_json::from_slice(&raw).expect("source is valid JSON");
    let expected_changes = value["changes"].as_array().map_or(0, Vec::len);
    let expected_history = value["shadow_history"].as_array().map_or(0, Vec::len);
    let expected_ledger = value["drift_ledger"].as_array().map_or(0, Vec::len);

    let mut dir = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.push(format!("graft-cp-live-{}-{nanos}", std::process::id()));
    let dest_dir = dir.join("cp-state").join("nwverse");
    fs::create_dir_all(&dest_dir).unwrap();
    let dest = dest_dir.join("persona.json");
    fs::write(&dest, &raw).unwrap();

    // Stash expectations next to the dir for the assertions below.
    let meta = serde_json::json!({
        "changes": expected_changes,
        "history": expected_history,
        "ledger": expected_ledger,
        "ref_epoch": value["ref_epoch"].as_u64().unwrap_or(0),
        "next_change_number": value["next_change_number"].as_i64().unwrap_or(0),
    });
    fs::write(
        dir.join("expected.json"),
        serde_json::to_vec(&meta).unwrap(),
    )
    .unwrap();
    dir
}

#[test]
fn opens_live_go_state_with_zero_errors_and_matching_counts() {
    let dir = copy_live_state_to_temp();
    let expected: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("expected.json")).unwrap()).unwrap();

    let store = Store::open(&dir).expect("Store::open must deserialize live Go state");

    let repos = store.list_repos();
    assert_eq!(repos.len(), 1, "exactly one copied repo");
    assert_eq!(repos[0].owner, "nwverse");
    assert_eq!(repos[0].name, "persona");
    assert_eq!(repos[0].full_name(), "nwverse/persona");

    let changes = store.list_changes("nwverse", "persona", None).unwrap();
    assert_eq!(
        changes.len(),
        expected["changes"].as_u64().unwrap() as usize,
        "change count must match the live file"
    );

    // Every change round-trips its identity and enum state.
    for c in &changes {
        assert!(c.number > 0);
        assert!(!c.mergeability.kind.as_str().is_empty());
    }

    let report = store.get_shadow_report("nwverse", "persona").unwrap();
    assert_eq!(
        report.samples_count as usize,
        expected["history"].as_u64().unwrap() as usize,
        "shadow history count must match"
    );
    assert_eq!(
        report.confirmed_followups as usize,
        expected["ledger"].as_u64().unwrap() as usize,
        "drift ledger count must match"
    );

    let epoch = store.current_ref_epoch("nwverse", "persona").unwrap();
    assert_eq!(epoch, expected["ref_epoch"].as_u64().unwrap());

    // The next-change counter must be preserved: a brand-new change with no
    // number is assigned exactly the stored `next_change_number`.
    let fresh = graft_cp::controlplane::zero_change();
    let assigned = store
        .upsert_change("nwverse", "persona", fresh)
        .expect("upsert on copied state");
    assert_eq!(
        assigned.number,
        expected["next_change_number"].as_i64().unwrap(),
        "next_change_number must survive deserialization"
    );

    // The next-change counter must be preserved (or defaulted to 1).
    let cfg = store.get_repo("nwverse", "persona").unwrap();
    assert_eq!(cfg.default_branch, "main");
    assert_eq!(cfg.mode.as_str(), "shadow_read_only");

    // Sanity: the observed snapshot at authoring time (guards against a
    // silently-broken parser that drops records).
    assert!(changes.len() >= 100, "expected a large live change set");
    assert!(report.samples_count >= 50, "expected live shadow history");

    let _ = fs::remove_dir_all(&dir);
}
