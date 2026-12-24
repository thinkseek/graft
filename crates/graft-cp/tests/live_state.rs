//! Hermetic Go-compat state deserialization test + optional read-only N252
//! live state cross-check. Always passes on any machine; when the live N252
//! state file exists, verifies it read-only as well without mutating it.

use std::fs;
use std::path::PathBuf;

use graft_cp::store::Store;

const LIVE_STATE: &str = "/data01/graft/data/cp-state/nwverse/persona.json";

fn write_hermetic_go_compat_fixture() -> PathBuf {
    let mut dir = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    dir.push(format!("graft-cp-compat-{}-{nanos}", std::process::id()));
    let dest_dir = dir.join("cp-state").join("nwverse");
    fs::create_dir_all(&dest_dir).unwrap();
    let fixture = serde_json::json!({
        "config": {
            "owner": "nwverse",
            "name": "persona",
            "default_branch": "main",
            "mode": "shadow_read_only",
            "upstream_url": "https://github.com/nwverse/persona.git",
            "hotspot_paths": null,
            "protected_paths": null,
            "created_at": "2026-12-18T00:00:00Z"
        },
        "ref_epoch": 42,
        "next_change_number": 3,
        "changes": [
            {
                "number": 1,
                "change_id": "pr-1",
                "title": "legacy go change",
                "source_ref": "refs/pull/1/head",
                "target_branch": "main",
                "head_oid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "base_oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "state": "open",
                "author": {"kind": "human", "login": "dev"},
                "created_at": "2026-12-18T00:00:00Z",
                "updated_at": "2026-12-18T00:00:00Z",
                "mergeability": {"kind": "clean"},
                "touched_paths": null,
                "deleted_paths": null,
                "blast_modules": null,
                "hotspot_hits": null,
                "protected_hits": null
            }
        ],
        "leases": null,
        "attestations": null,
        "artifacts": null,
        "shadow_history": [
            {
                "synced_at": "2026-12-18T00:00:00Z",
                "base_oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "repo_disk_bytes": 4096,
                "hidden_ref_count": 0,
                "open_pr_count": 1,
                "conflict_pr_count": 0,
                "overlap_pair_count": 0,
                "hotspot_contention": 0,
                "train_clean_count": 1,
                "train_blocked_count": 0,
                "sync_duration_ms": 120
            }
        ],
        "drift_ledger": []
    });
    fs::write(
        dest_dir.join("persona.json"),
        serde_json::to_vec_pretty(&fixture).unwrap(),
    )
    .unwrap();
    dir
}

#[test]
fn opens_hermetic_go_compat_state_with_null_slices() {
    let dir = write_hermetic_go_compat_fixture();
    let store = Store::open(&dir).expect("Store::open must deserialize Go-format state");
    let repos = store.list_repos();
    assert_eq!(repos.len(), 1);
    let changes = store.list_changes("nwverse", "persona", None).unwrap();
    assert_eq!(changes.len(), 1);
    assert_eq!(changes[0].number, 1);
    let _ = fs::remove_dir_all(&dir);
}

fn copy_live_state_to_temp() -> Option<PathBuf> {
    let src = PathBuf::from(LIVE_STATE);
    if !src.exists() {
        return None;
    }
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
    Some(dir)
}

#[test]
fn opens_live_go_state_with_zero_errors_and_matching_counts() {
    let Some(dir) = copy_live_state_to_temp() else {
        // Non-N252 host: hermetic compat test above already verifies Go-format loading.
        return;
    };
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
