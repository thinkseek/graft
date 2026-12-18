//! CP/DP RPC wire types.
//!
//! Rust port of `internal/wire/wire.go` and `internal/wire/spawn.go`.
//! JSON field names match the Go tags exactly. Go's `[]byte` fields encode as
//! standard base64 strings, so `bundle_bytes` uses a small serde adapter over
//! the existing `base64` dependency.

use serde::{Deserialize, Serialize};

use crate::federation::{FencingToken, FencingVerdict, QuorumCert, SignedCOB};
use crate::model::{ArtifactMeta, Change, CustomScanRule, Principal, RepoModeKind, Timestamp};

/// Shared internal token header name.
pub const INTERNAL_TOKEN_HEADER: &str = "X-Graft-Internal-Token";

/// Per-call idempotency key header (#17). A single logical RPC call reuses
/// the same key across its transient retries so a retried mutation is safe.
pub const IDEMPOTENCY_KEY_HEADER: &str = "X-Graft-Idempotency-Key";

// ---------------------------------------------------------------------------
// base64 adapter for Go `[]byte` JSON semantics
// ---------------------------------------------------------------------------

mod base64_bytes {
    use base64::Engine;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
        serializer.serialize_str(&encoded)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(raw)
            .map_err(serde::de::Error::custom)
    }
}

// ---------------------------------------------------------------------------
// Core Git RPC
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoKey {
    pub owner: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ref {
    pub name: String,
    pub oid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitMeta {
    pub oid: String,
    pub tree_oid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<String>,
    pub author_name: String,
    pub author_email: String,
    pub author_date: String,
    pub subject: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub body: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnsureRepoRequest {
    pub owner: String,
    pub name: String,
    pub default_branch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bundle_uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveRefRequest {
    pub owner: String,
    pub name: String,
    pub rev: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveRefResponse {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub oid: String,
    pub found: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitInfoRequest {
    pub owner: String,
    pub name: String,
    pub rev: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRequest {
    pub owner: String,
    pub name: String,
    pub base: String,
    pub head: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffResponse {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merge_base: String,
    pub has_merge_base: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub added: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub modified: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deleted: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadBlobRequest {
    pub owner: String,
    pub name: String,
    pub rev: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadBlobResponse {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content: String,
    pub found: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeTreeJob {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merge_base: String,
    pub tree_a: String,
    pub tree_b: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeTreeResult {
    pub clean: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tree_oid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchMergeTreeRequest {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
    pub jobs: Vec<MergeTreeJob>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchMergeTreeResponse {
    pub results: Vec<MergeTreeResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRequest {
    pub owner: String,
    pub name: String,
    pub base_oid: String,
    pub head_oid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub privacy_literals: Vec<String>,
    pub reject_ai_trailer: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
    /// Maximum single blob size in bytes (0 = CP/default 5 MiB).
    #[serde(default)]
    pub max_blob_bytes: u64,
    /// Maximum total scanned byte budget (0 = CP/default 16 MiB).
    #[serde(default)]
    pub max_scan_bytes: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_rules: Vec<CustomScanRule>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scan_exclude_globs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanResponse {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub code: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRefRequest {
    pub owner: String,
    pub name: String,
    pub r#ref: String,
    pub new_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_old_oid: String,
    pub fencing_epoch: u64,
}

/// Zero-worktree `git commit-tree` RPC used by the speculative train (#25).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitTreeRequest {
    pub owner: String,
    pub name: String,
    pub tree_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent_oid: String,
    pub author_name: String,
    pub author_email: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitTreeResponse {
    pub commit_oid: String,
}

/// Push one ref to an upstream remote (shadow write-through, #34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPushRequest {
    pub owner: String,
    pub name: String,
    pub upstream_url: String,
    /// Full local source ref (e.g. `refs/heads/feat/x`).
    pub source_ref: String,
    /// Full destination ref (e.g. `refs/heads/feat/x`).
    pub dest_ref: String,
    pub default_branch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPushResponse {
    pub pushed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandRequest {
    pub owner: String,
    pub name: String,
    pub target_branch: String,
    pub expected_base: String,
    pub head_oid: String,
    pub actor: String,
    pub commit_message: String,
    pub fencing_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LandResponse {
    pub clean: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub commit_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tree_oid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflict_paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShadowFetchRequest {
    pub owner: String,
    pub name: String,
    pub upstream_url: String,
    pub default_branch: String,
    pub hide_ref_prefixes: Vec<String>,
    pub shallow_depth: i64,
    pub fetch_all_kept: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pr_numbers: Vec<i64>,
    pub fencing_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShadowFetchResponse {
    pub base_oid: String,
    pub upstream_ref_count: i64,
    pub kept_ref_count: i64,
    pub hidden_ref_count: i64,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub hidden_prefix_counts: std::collections::BTreeMap<String, i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kept_refs: Vec<Ref>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub pr_heads: std::collections::BTreeMap<i64, String>,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub pruned_pr_refs: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pr_fetch_warnings: Vec<String>,
    pub repo_disk_bytes: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainRequest {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub default_branch: String,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub artifact_max_age_seconds: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub refresh_bundle: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainResponse {
    pub disk_bytes_before: i64,
    pub disk_bytes_after: i64,
    pub packs_before: i64,
    pub packs_after: i64,
    pub artifacts_swept: i64,
    pub artifacts_bytes_swept: i64,
    pub commit_graph_written: bool,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub bundle_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bundle_uri: String,
    pub duration_ms: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizeGitRequest {
    pub owner: String,
    pub name: String,
    pub service: String,
    pub actor: String,
    pub view: String,
    /// Raw client `Authorization` header (`Bearer …` or `Basic …`), forwarded
    /// by the data plane. The Control Plane authenticates it; `actor` is
    /// never trusted for identity in strict mode.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub authorization: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizeGitResponse {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub default_branch: String,
    pub mode: RepoModeKind,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hide_ref_prefixes: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bundle_uri: String,
    /// Server-authenticated principal bound to the verified token (or the
    /// dev-open principal). Never derived from a client header.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
    /// HTTP-style auth status: 200 ok, 401 unauthorized, 403 forbidden,
    /// 404 not found. `0` is the legacy default and is treated as 200 when
    /// `allowed` is true / 404 when false.
    #[serde(default)]
    pub auth_status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRefUpdate {
    pub old_oid: String,
    pub new_oid: String,
    pub ref_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRequest {
    pub kind: String,
    pub repo: String,
    pub actor: String,
    pub updates: Vec<HookRefUpdate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub push_options: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
    /// Server-authenticated principal forwarded by the data plane over the
    /// internal, hook-token-protected bridge. The Control Plane prefers this
    /// over the plain `actor` string and never trusts client headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<Principal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookRefResult {
    pub ref_name: String,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actual_ref: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub new_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookResponse {
    pub allowed: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub results: Vec<HookRefResult>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PersonaPRStatus {
    pub number: String,
    pub canonical_url: String,
    pub title: String,
    pub state: String,
    pub draft: bool,
    pub head_sha: String,
    pub head_ref: String,
    pub base_ref: String,
    pub base_sha: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merge_commit: String,
    pub mergeable: String,
    pub ci_state: String,
    /// Live policy hash the status was evaluated against (#32).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_hash: String,
    /// Human-readable gate verdict detail (missing/failed checks, stale proof,
    /// `base_also_failed=true`). Empty when the gate is satisfied/unspecified.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gate_reason: String,
    pub author: String,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub train_position: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blast_modules: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hotspot_hits: Vec<String>,
    pub updated_at: Timestamp,
}

// ---------------------------------------------------------------------------
// Federation / COB / Spawn bundle (internal/wire/spawn.go)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct COBWriteRequest {
    pub owner: String,
    pub name: String,
    pub cob: SignedCOB,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct COBWriteResponse {
    pub ref_name: String,
    pub blob_oid: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct COBListRequest {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub prefix: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct COBListResponse {
    pub cobs: Vec<SignedCOB>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSyncRequest {
    pub owner: String,
    pub name: String,
    pub peer_git_url: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PeerSyncResponse {
    pub fetched_refs: i64,
    pub cobs: Vec<SignedCOB>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FailoverRequest {
    pub owner: String,
    pub name: String,
    pub cert: QuorumCert,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailoverResponse {
    pub persisted_term: u64,
    pub node_id: String,
    pub boot_id: String,
    pub leader_pub_key: String,
}

/// Mirrors `thinkseek/spawn` `AgentReturn`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpawnBundleIngestRequest {
    pub owner: String,
    pub name: String,
    pub task_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_branch: String,
    pub base_oid: String,
    pub head_oid: String,
    pub bundle_sha256: String,
    pub bundle_base64: String,
    pub authority: FencingToken,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_change: Option<SignedCOB>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnBundleIngestDPRequest {
    pub owner: String,
    pub name: String,
    pub target_ref: String,
    pub bundle_sha256: String,
    /// Go `[]byte` → base64 JSON string.
    #[serde(with = "base64_bytes")]
    pub bundle_bytes: Vec<u8>,
    pub fencing_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnBundleIngestDPResponse {
    pub ref_name: String,
    pub head_oid: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SpawnBundleIngestResponse {
    pub fencing_verdict: FencingVerdict,
    pub change: Change,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cob_ref: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederationSyncResponse {
    pub repo: String,
    pub peer_git_url: String,
    pub total_cobs: i64,
    pub valid_cobs: i64,
    pub rejected_cobs: i64,
    pub projected_change: i64,
    pub projected_attest: i64,
    pub state_digest: String,
}

/// Artifact put/get signatures retained as metadata for parity; the byte
/// payload itself stays outside the JSON wire structs.
pub type ArtifactPutMeta = ArtifactMeta;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::federation::FencingVerdict;
    use serde_json::json;

    #[test]
    fn spawn_ingest_request_matches_go_json_shape() {
        let req = SpawnBundleIngestRequest {
            owner: "nwverse".into(),
            name: "spawn-fed".into(),
            task_id: "task-42".into(),
            title: "Spawn Task 42".into(),
            target_branch: "main".into(),
            base_oid: "b".repeat(40),
            head_oid: "h".repeat(40),
            bundle_sha256: "a".repeat(64),
            bundle_base64: "AAAA".into(),
            authority: FencingToken {
                node_id: "n252".into(),
                boot_id: "boot-1".into(),
                lease_epoch: 3,
            },
            actor: String::new(),
            signed_change: None,
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(
            v["authority"],
            json!({"node_id":"n252","boot_id":"boot-1","lease_epoch":3})
        );
        assert_eq!(v["task_id"], "task-42");
        assert!(v.get("actor").is_none()); // omitempty
        assert!(v.get("signed_change").is_none());

        // Deserialize the exact Go test fixture shape.
        let raw = json!({
            "owner":"nwverse","name":"spawn-fed","task_id":"task-42",
            "title":"Spawn Task 42","target_branch":"main",
            "base_oid":"b","head_oid":"h","bundle_sha256":"s","bundle_base64":"eA==",
            "authority":{"node_id":"n252","boot_id":"boot-1","lease_epoch":3}
        });
        let parsed: SpawnBundleIngestRequest = serde_json::from_value(raw).unwrap();
        assert_eq!(parsed.authority.lease_epoch, 3);
    }

    #[test]
    fn dp_bundle_bytes_use_go_base64_semantics() {
        let req = SpawnBundleIngestDPRequest {
            owner: "o".into(),
            name: "n".into(),
            target_ref: "refs/heads/main".into(),
            bundle_sha256: "x".into(),
            bundle_bytes: vec![0x78, 0x79, 0x7a], // "xyz"
            fencing_epoch: 7,
        };
        let v = serde_json::to_value(&req).unwrap();
        assert_eq!(v["bundle_bytes"], "eHl6");
        let back: SpawnBundleIngestDPRequest = serde_json::from_value(v).unwrap();
        assert_eq!(back.bundle_bytes, vec![0x78, 0x79, 0x7a]);
    }

    #[test]
    fn ingest_response_verdict_tag_roundtrips() {
        let principal = crate::model::Principal {
            kind: crate::model::PrincipalKind::Agent,
            login: "w".into(),
            agent_id: String::new(),
            machine_id: String::new(),
            session_id: String::new(),
            role: None,
        };
        let mergeability = crate::model::Mergeability {
            kind: crate::model::MergeabilityKind::Clean,
            base_oid: String::new(),
            head_oid: String::new(),
            result_tree_oid: String::new(),
            conflict_paths: Vec::new(),
            mechanical_only: false,
            reason: String::new(),
        };
        let change = Change {
            number: 1,
            change_id: "c".into(),
            title: "t".into(),
            source_ref: String::new(),
            target_branch: "main".into(),
            base_oid: "b".into(),
            head_oid: "h".into(),
            state: crate::model::ChangeStateKind::Queued,
            draft: false,
            author: principal,
            claim_issue: String::new(),
            touched_paths: Vec::new(),
            deleted_paths: Vec::new(),
            blast_modules: Vec::new(),
            core_paths: Vec::new(),
            hotspot_hits: Vec::new(),
            protected_hits: Vec::new(),
            mergeability,
            train_position: 0,
            speculative_tree_oid: String::new(),
            speculative_commit_oid: String::new(),
            train_evicted_head_oid: String::new(),
            merged_commit_oid: String::new(),
            upstream_url: String::new(),
            upstream_pr_number: 0,
            updated_at: Timestamp::default(),
        };
        let resp = SpawnBundleIngestResponse {
            fencing_verdict: FencingVerdict::Accepted {},
            change,
            cob_ref: String::new(),
        };
        let v = serde_json::to_value(&resp).unwrap();
        assert_eq!(v["fencing_verdict"]["kind"], "accepted");
        assert_eq!(v["change"]["state"], "queued");
        assert!(v.get("cob_ref").is_none());
    }

    #[test]
    fn internal_token_header_constant() {
        assert_eq!(INTERNAL_TOKEN_HEADER, "X-Graft-Internal-Token");
    }
}
