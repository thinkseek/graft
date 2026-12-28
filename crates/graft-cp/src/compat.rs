//! Compatibility shims for Go JSON zero-values and partial request bodies.
//!
//! The Go reference keeps string-kind enums as plain strings, so a zero value
//! serializes as `""` (for example a never-evaluated change's
//! `mergeability.kind`) and nil slices serialize as `null`. The Rust closed
//! ADTs and `Vec` fields reject both. This module normalizes a parsed
//! [`serde_json::Value`] before it is handed to the strongly typed
//! `graft-core` models, and provides skeleton-merge coercion for partial HTTP
//! request bodies that Go decodes into zero-value structs.

use serde_json::{Value, json};

use graft_core::model::{Change, RepoConfig};

use crate::error::{CpError, CpResult};

/// Every schema field that is a JSON sequence in the Go model / state.
/// An explicit `null` at one of these keys is a Go nil slice and becomes `[]`.
const SLICE_KEYS: &[&str] = &[
    "changes",
    "leases",
    "attestations",
    "artifacts",
    "shadow_history",
    "drift_ledger",
    "events",
    "hide_ref_prefixes",
    "protected_paths",
    "hotspot_paths",
    "privacy_literals",
    "touched_paths",
    "deleted_paths",
    "blast_modules",
    "core_paths",
    "hotspot_hits",
    "protected_hits",
    "conflict_paths",
    "paths",
    "warnings",
    "messages",
    "shared_paths",
    "pair_overlaps",
    "hotspot_contention",
    "entries",
    "recent_snapshots",
    "alerted_prs",
    "previous_alerts",
    "drift_alerts",
    "push_options",
    "updates",
    "results",
    "parents",
    "added",
    "modified",
    "all",
    "kept_refs",
    "pr_fetch_warnings",
    "cobs",
    "signatures",
    "pr_numbers",
];

/// Recursively normalize a Go-origin JSON value in place.
pub fn normalize_go_json(value: &mut Value) {
    normalize_node(value);
}

fn normalize_node(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for child in map.values_mut() {
                normalize_node(child);
            }
            fix_object(map);
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                normalize_node(item);
            }
        }
        _ => {}
    }
}

/// Schema fields that are JSON objects/maps; an explicit `null` becomes `{}`.
const MAP_KEYS: &[&str] = &[
    "hidden_prefix_counts",
    "alerted_pr_notes",
    "alerted_pr_heads",
    "cumulative_hotspots",
];

fn fix_object(map: &mut serde_json::Map<String, Value>) {
    // Explicit Go nil slices -> empty sequences.
    for key in SLICE_KEYS {
        if let Some(v) = map.get_mut(*key)
            && v.is_null()
        {
            *v = json!([]);
        }
    }
    for key in MAP_KEYS {
        if let Some(v) = map.get_mut(*key)
            && v.is_null()
        {
            *v = json!({});
        }
    }

    // Mergeability zero kind ("") means "never checked".
    if let Some(kind) = map
        .get_mut("mergeability")
        .and_then(|m| m.as_object_mut())
        .and_then(|m| m.get_mut("kind"))
        && kind.as_str() == Some("")
    {
        *kind = json!("unchecked");
    }

    // Principal zero kind behaves as a human actor in stored state.
    if let Some(kind) = map
        .get_mut("author")
        .and_then(|a| a.as_object_mut())
        .and_then(|a| a.get_mut("kind"))
        && kind.as_str() == Some("")
    {
        *kind = json!("human");
    }

    // Change state zero -> open (Store.UpsertChange applies the same default).
    if let Some(state) = map.get_mut("state")
        && state.as_str() == Some("")
    {
        *state = json!("open");
    }

    // Lease scope / attestation verdict zero values.
    if let Some(scope) = map.get_mut("scope_kind")
        && scope.as_str() == Some("")
    {
        *scope = json!("issue");
    }
    if let Some(verdict) = map.get_mut("verdict")
        && verdict.as_str() == Some("")
    {
        *verdict = json!("infra_error");
    }

    // Repo mode zero is derived from upstream_url, mirroring RepoConfig.Normalize.
    // Only objects that actually look like a RepoConfig (owner+name) are
    // touched so nested string->integer maps are never polluted.
    let looks_like_config = map.contains_key("owner") && map.contains_key("name");
    let mode_empty = map
        .get("mode")
        .and_then(Value::as_str)
        .is_none_or(|m| m.is_empty());
    if looks_like_config && mode_empty {
        let upstream = map
            .get("upstream_url")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let derived = if upstream.is_empty() {
            "primary"
        } else {
            "shadow_read_only"
        };
        map.insert("mode".to_string(), json!(derived));
    }
}

/// Deep-merge `overlay` on top of `base`; objects merge key-by-key, every
/// other value (including arrays) is replaced by the overlay.
pub fn deep_merge(base: &mut Value, overlay: Value) {
    match (base, overlay) {
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(slot) => deep_merge(slot, v),
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (base, overlay) => *base = overlay,
    }
}

fn zero_timestamp() -> Value {
    json!("0001-01-01T00:00:00Z")
}

/// Build a [`Change`] from a possibly-partial HTTP JSON body.
///
/// Go decodes into a zero `model.Change`; the required fields of the Rust
/// ADT are filled with zero values first and the request overlay wins.
pub fn change_from_value(mut body: Value) -> CpResult<Change> {
    // Strip server-managed fields so a request body can never forge train,
    // merge, or speculative state.
    if let Some(obj) = body.as_object_mut() {
        for key in [
            "merged_commit_oid",
            "speculative_tree_oid",
            "speculative_commit_oid",
            "train_position",
            "train_evicted_head_oid",
        ] {
            obj.remove(key);
        }
    }
    let mut skeleton = json!({
        "number": 0,
        "change_id": "",
        "title": "",
        "source_ref": "",
        "target_branch": "",
        "base_oid": "",
        "head_oid": "",
        "state": "open",
        "draft": false,
        "author": {
            "kind": "human",
            "login": "",
            "agent_id": "",
            "machine_id": "",
            "session_id": ""
        },
        "claim_issue": "",
        "touched_paths": [],
        "deleted_paths": [],
        "blast_modules": [],
        "core_paths": [],
        "hotspot_hits": [],
        "protected_hits": [],
        "mergeability": {
            "kind": "unchecked",
            "base_oid": "",
            "head_oid": "",
            "result_tree_oid": "",
            "conflict_paths": [],
            "mechanical_only": false,
            "reason": ""
        },
        "train_position": 0,
        "speculative_tree_oid": "",
        "merged_commit_oid": "",
        "upstream_url": "",
        "updated_at": zero_timestamp()
    });
    deep_merge(&mut skeleton, body);
    normalize_go_json(&mut skeleton);
    let mut change: Change = serde_json::from_value(skeleton)
        .map_err(|e| CpError::Invalid(format!("invalid change body: {e}")))?;
    // Callers of this constructor create fresh changes; state transitions go
    // through PATCH or the land/train controllers.
    change.state = graft_core::model::ChangeStateKind::Open;
    Ok(change)
}

/// Build a [`RepoConfig`] from a possibly-partial create-repo body.
pub fn repo_config_from_value(body: Value) -> CpResult<RepoConfig> {
    let mut skeleton = json!({
        "owner": "",
        "name": "",
        "default_branch": "main",
        // Empty so normalize_go_json derives shadow_read_only from upstream_url,
        // exactly like Go RepoConfig.Normalize's zero-Mode branch.
        "mode": "",
        "upstream_url": "",
        "mirror_url": "",
        "bundle_uri": "",
        "hide_ref_prefixes": [],
        "protected_paths": [],
        "hotspot_paths": [],
        "privacy_literals": [],
        "reject_ai_trailer": false,
        "created_at": graft_core::model::Timestamp::now_utc().to_rfc3339_nano_display()
    });
    deep_merge(&mut skeleton, body);
    normalize_go_json(&mut skeleton);
    let mut cfg: RepoConfig = serde_json::from_value(skeleton)
        .map_err(|e| CpError::Invalid(format!("invalid repo config: {e}")))?;
    cfg.normalize()
        .map_err(|e| CpError::Invalid(e.to_string()))?;
    Ok(cfg)
}

/// Build a [`Principal`] from a possibly-partial JSON holder body.
pub fn principal_from_value(body: Value) -> graft_core::model::Principal {
    let mut skeleton = json!({
        "kind": "human",
        "login": "",
        "agent_id": "",
        "machine_id": "",
        "session_id": ""
    });
    deep_merge(&mut skeleton, body);
    normalize_go_json(&mut skeleton);
    serde_json::from_value(skeleton).unwrap_or_else(|_| crate::controlplane::zero_principal())
}

/// Build an [`Attestation`] from a possibly-partial HTTP JSON body.
pub fn attestation_from_value(body: Value) -> CpResult<graft_core::model::Attestation> {
    use graft_core::model::Timestamp;
    let mut skeleton = json!({
        "id": "",
        "check_id": "",
        "base_oid": "",
        "head_oid": "",
        "policy_hash": "",
        "verdict": "infra_error",
        "base_also_failed": false,
        "duration_ms": 0,
        "summary": "",
        "artifact_digest": "",
        "recorded_at": Timestamp::now_utc().to_rfc3339_nano_display()
    });
    deep_merge(&mut skeleton, body);
    normalize_go_json(&mut skeleton);
    let mut att: graft_core::model::Attestation = serde_json::from_value(skeleton)
        .map_err(|e| CpError::Invalid(format!("invalid attestation body: {e}")))?;
    // The server owns `recorded_at`; a client-supplied (possibly future)
    // timestamp must not pin the latest-verdict selection.
    att.recorded_at = Timestamp::now_utc();
    att.created_by.clear();
    Ok(att)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_slices_and_empty_kinds_normalize() {
        let mut v = json!({
            "owner": "nwverse", "name": "r",
            "changes": null,
            "mergeability": {"kind": ""},
            "author": {"kind": "", "login": "a"},
            "state": "",
            "upstream_url": "https://github.com/o/r.git"
        });
        normalize_go_json(&mut v);
        assert_eq!(v["changes"], json!([]));
        assert_eq!(v["mergeability"]["kind"], "unchecked");
        assert_eq!(v["author"]["kind"], "human");
        assert_eq!(v["state"], "open");
        assert_eq!(v["mode"], "shadow_read_only");
    }

    #[test]
    fn partial_change_body_coerces() {
        let c = change_from_value(json!({"title": "t", "source_ref": "refs/heads/x"})).unwrap();
        assert_eq!(c.title, "t");
        assert_eq!(c.source_ref, "refs/heads/x");
        assert_eq!(c.state, graft_core::model::ChangeStateKind::Open);
    }
}
