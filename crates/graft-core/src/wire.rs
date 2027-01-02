//! CP/DP RPC wire types.
//!
//! Rust port of `internal/wire/wire.go` and `internal/wire/spawn.go`.
//! JSON field names match the Go tags exactly. Go's `[]byte` fields encode as
//! standard base64 strings, so `bundle_bytes` uses a small serde adapter over
//! the existing `base64` dependency.

use serde::{Deserialize, Serialize};

use crate::federation::{FencingToken, FencingVerdict, QuorumCert, SignedCOB};
use crate::mechanical::PathResolution;
use crate::model::{Change, CustomScanRule, Principal, RepoModeKind, Timestamp};

/// Shared internal token header name.
pub const INTERNAL_TOKEN_HEADER: &str = "X-Graft-Internal-Token";

// ---------------------------------------------------------------------------
// Canonical closed Push Option ADT (#13, ADR-015 Link 1)
// ---------------------------------------------------------------------------

/// The single canonical vocabulary of Graft `git push -o <key>=<value>`
/// options shared at compile time by `graft-git` (the drop-in wrapper) and
/// `graft-cp` (the enforcing Control Plane).
///
/// Before Link 1 the wrapper emitted a legacy `graft.lease=` key while the
/// Control Plane read `lease`/`claim`/`strict-lease` from a free-form map, so
/// the lease fence could silently never fire. This closed ADT is the one
/// source of truth for the wire spelling; both sides must parse/emit through
/// [`PushOption::parse_wire`] / [`PushOption::to_wire`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PushOption {
    /// `lease=<id>` — fencing lease id acquired through the CP API.
    Lease(String),
    /// `claim=<paths-or-issue>` — issue/path claim carried with the push.
    Claim(String),
    /// `agent=<id>` — originating agent identity label.
    Agent(String),
    /// `session=<id>` — originating agent session id.
    Session(String),
    /// `change-id=<id>` — explicit Change-Id for `refs/for/` pushes.
    ChangeId(String),
    /// `title=<text>` — change title override.
    Title(String),
    /// `strict-lease=true|false` — hard-reject lease contention instead of warn.
    StrictLease(bool),
}

impl PushOption {
    /// Canonical wire key for this option (without the `=` value).
    #[must_use]
    pub fn key(&self) -> &'static str {
        match self {
            Self::Lease(_) => "lease",
            Self::Claim(_) => "claim",
            Self::Agent(_) => "agent",
            Self::Session(_) => "session",
            Self::ChangeId(_) => "change-id",
            Self::Title(_) => "title",
            Self::StrictLease(_) => "strict-lease",
        }
    }

    /// Render the exact `-o` value, e.g. `lease=lease-123` or
    /// `strict-lease=true`.
    #[must_use]
    pub fn to_wire(&self) -> String {
        match self {
            Self::StrictLease(value) => format!("{}={value}", self.key()),
            Self::Lease(value)
            | Self::Claim(value)
            | Self::Agent(value)
            | Self::Session(value)
            | Self::ChangeId(value)
            | Self::Title(value) => format!("{}={value}", self.key()),
        }
    }

    /// Parse one raw `git push -o` token into the closed ADT. Returns `None`
    /// for unknown keys or a malformed `strict-lease` boolean. A bare
    /// `strict-lease` token (no `=`) means `true`, mirroring Git's boolean
    /// push-option convention.
    pub fn parse_wire(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (key, value) = match raw.split_once('=') {
            Some((key, value)) => (key.trim(), value.trim()),
            None => (raw, ""),
        };
        match key {
            "lease" => Some(Self::Lease(value.to_string())),
            "claim" => Some(Self::Claim(value.to_string())),
            "agent" => Some(Self::Agent(value.to_string())),
            "session" => Some(Self::Session(value.to_string())),
            "change-id" => Some(Self::ChangeId(value.to_string())),
            "title" => Some(Self::Title(value.to_string())),
            "strict-lease" => {
                let flag = if value.is_empty() {
                    true
                } else {
                    parse_strict_bool(value)?
                };
                Some(Self::StrictLease(flag))
            }
            _ => None,
        }
    }
}

fn parse_strict_bool(raw: &str) -> Option<bool> {
    match raw {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Extract the first non-empty canonical `lease=<id>` from raw push options.
#[must_use]
pub fn lease_id_from_push_options(raw_options: &[String]) -> Option<String> {
    raw_options.iter().find_map(|raw| {
        PushOption::parse_wire(raw).and_then(|opt| match opt {
            PushOption::Lease(id) if !id.is_empty() => Some(id),
            _ => None,
        })
    })
}

/// True when any raw push option is canonical `strict-lease` enabled.
#[must_use]
pub fn strict_lease_enabled(raw_options: &[String]) -> bool {
    raw_options.iter().any(|raw| {
        matches!(
            PushOption::parse_wire(raw),
            Some(PushOption::StrictLease(true))
        )
    })
}

// ---------------------------------------------------------------------------
// base64 adapter for Go `[]byte` JSON semantics
// ---------------------------------------------------------------------------

/// Strict allowlist for publicly servable Bundle-URI filenames under
/// `/{owner}/{repo}/bundles/{file}` (#11): `list`, `base.bundle`, or
/// `inc-<digits>.bundle`. Never allows traversal, `.tmp`, or `manifest.json`.
#[must_use]
pub fn is_valid_bundle_filename(file: &str) -> bool {
    if file == "list" || file == "base.bundle" {
        return true;
    }
    let Some(mid) = file
        .strip_prefix("inc-")
        .and_then(|s| s.strip_suffix(".bundle"))
    else {
        return false;
    };
    !mid.is_empty() && mid.len() <= 20 && mid.bytes().all(|b| b.is_ascii_digit())
}

/// Encode raw bytes using standard RFC 4648 base64 (zero extra crate dep for
/// callers outside `graft-core`, #19).
#[must_use]
pub fn encode_base64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Compute lowercase hex SHA-256 digest of `bytes` (zero extra crate dep for
/// CLI callers such as `graft artifact migrate-refs --dry-run`, #40).
#[must_use]
pub fn sha256_hex_bytes(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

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

/// Controls how [`crate::traits::DataPlaneClient::diff`] computes path stats
/// when `base` is non-empty.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiffMode {
    /// Use `merge-base(base, head)` when available, else fall back to a direct
    /// two-tree diff against `base` (quarantine scan and explicit compare).
    FallbackTwoDot {},
    /// Compute path stats only when `merge-base(base, head)` exists (or `base`
    /// is empty/zero). Prevents shallow-clipped or unrelated PRs from emitting
    /// tens of thousands of unrelated trunk paths.
    RequireMergeBase {},
    /// Resolve `merge-base(base, head)` only and skip spawning `git diff-tree`.
    MergeBaseOnly {},
}

impl Default for DiffMode {
    fn default() -> Self {
        Self::FallbackTwoDot {}
    }
}

impl DiffMode {
    #[must_use]
    pub fn is_default(&self) -> bool {
        matches!(self, Self::FallbackTwoDot {})
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRequest {
    pub owner: String,
    pub name: String,
    pub base: String,
    pub head: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
    #[serde(default, skip_serializing_if = "DiffMode::is_default")]
    pub mode: DiffMode,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

impl ReadBlobResponse {
    #[must_use]
    pub fn missing() -> Self {
        Self {
            content: String::new(),
            found: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    pub rev: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReadBlobsRequest {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
    pub items: Vec<BlobRef>,
    /// Skip blobs larger than this byte cap (0 = default 4 MiB limit).
    #[serde(default)]
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchReadBlobsResponse {
    pub blobs: Vec<ReadBlobResponse>,
}

// ---------------------------------------------------------------------------
// Read-only code-browsing APIs (web console)
// ---------------------------------------------------------------------------

/// Closed kind vocabulary for a directory entry. Unit variants are written
/// `Variant {}` so the internally-tagged ADT gate (`check-adt.py`) stays green.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TreeEntryKind {
    Blob {},
    Tree {},
    Submodule {},
    Symlink {},
}

/// One parsed `git ls-tree -l -z` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeEntry {
    pub name: String,
    pub path: String,
    pub kind: TreeEntryKind,
    /// Raw Git mode, e.g. `100644`, `40000`, `120000`, `160000`.
    pub mode: String,
    pub oid: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTreeRequest {
    pub owner: String,
    pub name: String,
    pub rev: String,
    #[serde(default)]
    pub path: String,
    /// When true, traverse subtrees recursively (`git ls-tree -r -t -l -z`, #19).
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub recursive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListTreeResponse {
    pub rev: String,
    pub resolved_oid: String,
    pub path: String,
    pub entries: Vec<TreeEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_at: Option<usize>,
}

/// Blob preview payload. Text is carried as a validated UTF-8 string; binary
/// blobs never leave the DP as bytes (the browser renders a banner).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlobPayload {
    Text {
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        truncated_at: Option<u64>,
    },
    Binary {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadBlobPreviewRequest {
    pub owner: String,
    pub name: String,
    pub rev: String,
    pub path: String,
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadBlobPreviewResponse {
    pub rev: String,
    pub resolved_oid: String,
    pub path: String,
    pub size: u64,
    pub payload: BlobPayload,
}

/// Target selector for [`ReadGitBlobRequest`] (#19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BlobLookup {
    /// Read a blob directly by its 40-hex Git object SHA.
    Oid { oid: String },
    /// Read a blob by revision and repository-relative file path.
    Path { rev: String, path: String },
}

/// Size-bounded raw blob read returning standard base64 payload (#19).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadGitBlobRequest {
    pub owner: String,
    pub name: String,
    pub lookup: BlobLookup,
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadGitBlobResponse {
    pub oid: String,
    pub size: u64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_base64: String,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub truncated: bool,
}

/// A single commit row for the browsing log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitSummary {
    pub oid: String,
    pub short_oid: String,
    pub subject: String,
    pub body: String,
    pub author_name: String,
    pub author_email: String,
    pub authored_at: String,
    pub parents: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCommitsRequest {
    pub owner: String,
    pub name: String,
    pub rev: String,
    /// Optional base revision to exclude (`git log <rev> ^<exclude>`), used by
    /// PR commit listings (#20). Empty keeps legacy full-history traversal.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exclude: String,
    #[serde(default)]
    pub path: String,
    pub limit: usize,
    pub skip: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCommitsResponse {
    pub rev: String,
    pub commits: Vec<CommitSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_skip: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchDiffRequest {
    pub owner: String,
    pub name: String,
    pub base: String,
    pub head: String,
    pub max_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchDiffResponse {
    pub base: String,
    pub head: String,
    pub diff: String,
    pub files_changed: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncated_at: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeTreeJob {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merge_base: String,
    pub tree_a: String,
    pub tree_b: String,
    /// Trusted-policy-declared mechanical resolutions for this job's
    /// conflict paths. Empty means plain merge-tree behavior.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolutions: Vec<PathResolution>,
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
    /// Paths deterministically resolved by the Data Plane and verified in
    /// the returned `tree_oid` (#26).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_resolved_paths: Vec<String>,
}

impl MergeTreeResult {
    #[must_use]
    pub fn error(msg: impl Into<String>) -> Self {
        Self {
            clean: false,
            tree_oid: String::new(),
            conflict_paths: Vec::new(),
            error: msg.into(),
            auto_resolved_paths: Vec::new(),
        }
    }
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
pub struct ChainMergeTreeStep {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merge_base: String,
    pub head: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainMergeTreeRequest {
    pub owner: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_env: Vec<String>,
    pub base_tree: String,
    pub steps: Vec<ChainMergeTreeStep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainMergeTreeResponse {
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

/// Scope selector for zero-checkout bare-ODB tree/delta content scanning.
/// `Delta` compares `merge_base(base, head)..head` (final added/modified/typechanged blobs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TreeScanScope {
    FullTree { rev: String },
    Delta { base: String, head: String },
}

/// Explicit binary-blob policy for bare-ODB tree scanning.
/// Defaults to `ScanRaw` (fail-closed, scanning all blobs); `SkipBinary` is an
/// explicit caller opt-in that skips blobs containing NUL in the first 8 KiB.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TreeScanBinaryMode {
    SkipBinary {},
    ScanRaw {},
}

impl Default for TreeScanBinaryMode {
    fn default() -> Self {
        Self::ScanRaw {}
    }
}

/// Closed fail-closed outcome of a bare-ODB tree/delta scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TreeScanOutcome {
    Clean {},
    Findings {},
    Truncated { reason: String },
}

/// One secret/privacy/custom-rule match produced by zero-checkout ODB scanning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeScanFinding {
    pub path: String,
    pub blob_oid: String,
    pub code: String,
    pub rule_id: String,
}

/// Public HTTP request body for `POST /api/v1/repos/{owner}/{repo}/scan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeScanRequest {
    pub scope: TreeScanScope,
    #[serde(default)]
    pub binary_mode: TreeScanBinaryMode,
    #[serde(default)]
    pub max_blob_bytes: u64,
    #[serde(default)]
    pub max_findings: usize,
}

/// Internal DP RPC request for `/internal/dp/git/scan-tree`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanTreeRequest {
    pub owner: String,
    pub name: String,
    pub req: TreeScanRequest,
    pub privacy_literals: Vec<String>,
    pub custom_rules: Vec<CustomScanRule>,
    pub scan_exclude_globs: Vec<String>,
    pub max_scan_bytes: u64,
}

/// Result of a zero-checkout bare-ODB scan (shared by DP RPC and public API).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeScanReport {
    pub outcome: TreeScanOutcome,
    pub repo: String,
    pub policy_base_oid: String,
    pub policy_hash: String,
    pub rev_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merge_base_oid: String,
    pub total_entries: u64,
    pub unique_blobs: u64,
    pub scanned_blobs: u64,
    pub cached_blobs: u64,
    pub excluded_paths: u64,
    pub oversized_blobs: u64,
    pub binary_blobs: u64,
    pub scanned_bytes: u64,
    pub duration_ms: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<TreeScanFinding>,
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

/// Push policy for the symmetric Primary↔peer `PeerReconcile` path.
///
/// `FeatureBranchOnly` preserves the historical #34 rule: the default branch is
/// never pushed directly (feature branches are forwarded through PR sync).
/// `DefaultBranchFastForward` permits a non-force fast-forward push of the
/// configured default branch so a Primary repo can converge with an ordinary
/// symmetric Git peer. The remote still enforces fast-forward; Graft never
/// sends `--force` or a `+` refspec under either policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UpstreamPushPolicy {
    FeatureBranchOnly {},
    DefaultBranchFastForward {},
    /// Delete a Graft-owned staging ref under `refs/heads/graft-sync/`.
    /// Never touches `default_branch` or any user branch.
    StagingRefDelete {},
}

impl Default for UpstreamPushPolicy {
    fn default() -> Self {
        Self::FeatureBranchOnly {}
    }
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
    /// Push policy. Missing on legacy callers defaults to feature-branch-only.
    #[serde(default)]
    pub policy: UpstreamPushPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPushResponse {
    pub pushed: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// Strategy used by [`crate::traits::DataPlaneClient::land`] to advance the
/// target branch (#27).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandMode {
    /// Squash via `git merge-tree` into a single new commit on `expected_base`
    /// (legacy default).
    Squash {},
    /// Create a genuine two-parent merge commit (`expected_base` + `head_oid`)
    /// using the `git merge-tree` result tree, preserving full branch history.
    Merge {},
    /// Strict fast-forward only: requires `expected_base` to be an ancestor of
    /// `head_oid` and atomically advances `refs/heads/<target>` to `head_oid`
    /// without minting a new commit.
    FfOnly {},
}

impl Default for LandMode {
    fn default() -> Self {
        Self::Squash {}
    }
}

impl LandMode {
    #[must_use]
    pub fn is_default(&self) -> bool {
        matches!(self, Self::Squash {})
    }

    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Squash {} => "squash",
            Self::Merge {} => "merge",
            Self::FfOnly {} => "ff_only",
        }
    }

    /// Parse a user/HTTP mode token (empty string defaults to `Squash {}`).
    pub fn parse_str(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "squash" => Ok(Self::Squash {}),
            "merge" | "merge_commit" | "merge-commit" => Ok(Self::Merge {}),
            "ff" | "ff_only" | "ff-only" | "fast-forward" | "fast_forward" => Ok(Self::FfOnly {}),
            other => Err(format!(
                "invalid land mode {other:?}; expected one of: squash, merge, ff_only"
            )),
        }
    }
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
    /// Optional second parent for a two-parent merge commit (PeerReconcile
    /// diverged convergence). Empty preserves the exact single-parent land.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub second_parent_oid: String,
    /// Land strategy (`squash` default, `merge`, or `ff_only`).
    #[serde(default, skip_serializing_if = "LandMode::is_default")]
    pub mode: LandMode,
}

/// Probe the relationship between the local default branch and a peer's ref.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerProbeRequest {
    pub owner: String,
    pub name: String,
    pub peer_url: String,
    pub branch: String,
}

/// Exact OIDs and computed [`PeerRelation`](crate::model::PeerRelation) from a
/// peer probe. The peer tip is fetched into a staging ref only; the tracked
/// local branch is never modified by the probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerProbeResponse {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub local_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub peer_oid: String,
    pub relation: crate::model::PeerRelation,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targeted_refspecs: Vec<String>,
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

/// Closed sum reporting the bundle-refresh outcome during repository
/// maintenance so API/CLI callers observe budget governance and reclamation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BundleRefreshOutcome {
    NotRequested {},
    Refreshed {
        bundle_bytes: i64,
        bundle_uri: String,
    },
    SkippedBudget {
        repo_bytes: i64,
        limit_bytes: i64,
        reclaimed_files: u64,
        reclaimed_bytes: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintainResponse {
    pub disk_bytes_before: i64,
    pub disk_bytes_after: i64,
    pub packs_before: i64,
    pub packs_after: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub ref_tables_before: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub ref_tables_after: i64,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub closed_changes_pruned: i64,
    pub artifacts_swept: i64,
    pub artifacts_bytes_swept: i64,
    pub commit_graph_written: bool,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub bundle_bytes: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bundle_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_outcome: Option<BundleRefreshOutcome>,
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
    /// Validated upstream URL for read-through pull-on-miss during shadow
    /// `git-upload-pack` fetches (empty for non-shadow or write services).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub read_through_upstream: String,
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

/// Closed delivery-gate state for Persona Code-Host adapters (#36).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DeliveryGateState {
    /// Mergeability is clean and all required exact-triple checks pass.
    Ready {},
    /// Awaiting mergeability evaluation or required checks.
    Pending {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
    },
    /// Blocked by merge conflict, failing required check, or draft status.
    Blocked {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        reason: String,
    },
    /// Change has already been merged.
    Merged {},
    /// Change was closed without merging.
    Closed {},
}

/// One exact-triple attestation embedded in [`MergeProof`] (#36).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeProofAttestation {
    pub id: String,
    pub check_id: String,
    pub verdict: String,
    pub base_oid: String,
    pub head_oid: String,
    pub policy_hash: String,
    #[serde(default, skip_serializing_if = "crate::model::is_default")]
    pub base_also_failed: bool,
    pub recorded_at: Timestamp,
}

/// Deterministic merge-proof summary returned by Persona Code-Host endpoints (#36).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MergeProof {
    pub base_oid: String,
    pub head_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merge_tree_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub speculative_tree_oid: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub policy_hash: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exact_attestations: Vec<MergeProofAttestation>,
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
    /// Closed delivery-gate verdict (#36).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_gate: Option<DeliveryGateState>,
    /// Structured merge proof carrying merge/speculative tree OIDs and exact attestations (#36).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merge_proof: Option<MergeProof>,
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

/// Trusted policy snapshot carried with a Spawn bundle ingest so the Data
/// Plane can quarantine-scan bundle commits/blobs before updating refs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpawnQuarantinePolicy {
    #[serde(default)]
    pub privacy_literals: Vec<String>,
    #[serde(default)]
    pub custom_rules: Vec<CustomScanRule>,
    #[serde(default)]
    pub scan_exclude_globs: Vec<String>,
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default)]
    pub reject_ai_trailer: bool,
    #[serde(default)]
    pub max_blob_bytes: u64,
    #[serde(default)]
    pub max_scan_bytes: u64,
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
    /// Compare-and-swap guard for the target ref update (hex OID; empty means
    /// the ref must not exist yet, i.e. the all-zero OID).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub expected_old_oid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine: Option<SpawnQuarantinePolicy>,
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
            quarantine: None,
            fencing_epoch: 7,
            expected_old_oid: String::new(),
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

    #[test]
    fn push_option_keys_are_canonical_and_closed() {
        assert_eq!(PushOption::Lease("l".into()).key(), "lease");
        assert_eq!(PushOption::Claim("c".into()).key(), "claim");
        assert_eq!(PushOption::Agent("a".into()).key(), "agent");
        assert_eq!(PushOption::Session("s".into()).key(), "session");
        assert_eq!(PushOption::ChangeId("c".into()).key(), "change-id");
        assert_eq!(PushOption::Title("t".into()).key(), "title");
        assert_eq!(PushOption::StrictLease(true).key(), "strict-lease");
    }

    #[test]
    fn push_option_wire_roundtrips() {
        for opt in [
            PushOption::Lease("lease-1".into()),
            PushOption::Claim("src/foo".into()),
            PushOption::Agent("agent-a".into()),
            PushOption::Session("sess-9".into()),
            PushOption::ChangeId("I0123456789".into()),
            PushOption::Title("fix: thing".into()),
            PushOption::StrictLease(true),
            PushOption::StrictLease(false),
        ] {
            let wire = opt.to_wire();
            let back = PushOption::parse_wire(&wire).expect("known canonical option parses");
            assert_eq!(opt, back, "roundtrip failed for {wire}");
        }
        assert_eq!(
            PushOption::parse_wire("strict-lease"),
            Some(PushOption::StrictLease(true))
        );
        assert_eq!(
            PushOption::parse_wire("strict-lease=false"),
            Some(PushOption::StrictLease(false))
        );
        // Legacy / unknown keys are outside the closed ADT.
        assert_eq!(PushOption::parse_wire("graft.lease=lease-1"), None);
        assert_eq!(PushOption::parse_wire("approval=tok"), None);
        assert_eq!(PushOption::parse_wire("strict-lease=maybe"), None);
    }

    #[test]
    fn lease_id_extracted_from_mixed_push_options() {
        let raw = vec![
            "agent=agent-a".to_string(),
            "lease=lease-42".to_string(),
            "strict-lease=true".to_string(),
        ];
        assert_eq!(
            lease_id_from_push_options(&raw),
            Some("lease-42".to_string())
        );
        assert_eq!(lease_id_from_push_options(&[]), None);
        assert_eq!(lease_id_from_push_options(&["lease=".to_string()]), None);
    }

    #[test]
    fn valid_bundle_filename_accepts_list_base_and_incrementals_only() {
        for ok in ["list", "base.bundle", "inc-1.bundle", "inc-00042.bundle"] {
            assert!(is_valid_bundle_filename(ok), "must accept {ok}");
        }
        for bad in [
            "manifest.json",
            "base.oid",
            "base.bundle.tmp",
            "inc-.bundle",
            "inc-abc.bundle",
            "../base.bundle",
            "inc-1/base.bundle",
        ] {
            assert!(!is_valid_bundle_filename(bad), "must reject {bad}");
        }
    }

    #[test]
    fn persona_pr_status_golden_contract_and_legacy_compat() {
        // Legacy pre-#36 JSON without delivery_gate / merge_proof must deserialize cleanly.
        let legacy_json = r#"{
            "number": "42",
            "canonical_url": "https://graft.local/acme/app/pull/42",
            "title": "feat: add cache",
            "state": "open",
            "draft": false,
            "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "head_ref": "feat/cache",
            "base_ref": "main",
            "base_sha": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "mergeable": "clean",
            "ci_state": "passed",
            "author": "alice",
            "updated_at": "2026-12-26T12:00:00Z"
        }"#;
        let legacy: PersonaPRStatus = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.number, "42");
        assert_eq!(legacy.mergeable, "clean");
        assert!(legacy.delivery_gate.is_none());
        assert!(legacy.merge_proof.is_none());

        // Current #36 golden JSON serializes closed DeliveryGateState + MergeProof cleanly.
        let mut full = legacy;
        full.delivery_gate = Some(DeliveryGateState::Ready {});
        full.merge_proof = Some(MergeProof {
            base_oid: "b".repeat(40),
            head_oid: "a".repeat(40),
            merge_tree_oid: "c".repeat(40),
            speculative_tree_oid: String::new(),
            policy_hash: "sha256:test".to_string(),
            exact_attestations: vec![MergeProofAttestation {
                id: "att-1".to_string(),
                check_id: "unit".to_string(),
                verdict: "pass".to_string(),
                base_oid: "b".repeat(40),
                head_oid: "a".repeat(40),
                policy_hash: "sha256:test".to_string(),
                base_also_failed: false,
                recorded_at: Timestamp::parse("2026-12-26T12:00:00Z").unwrap(),
            }],
        });
        let val = serde_json::to_value(&full).unwrap();
        assert_eq!(val["delivery_gate"]["kind"], "ready");
        assert_eq!(val["merge_proof"]["merge_tree_oid"], "c".repeat(40));
        assert_eq!(
            val["merge_proof"]["exact_attestations"][0]["check_id"],
            "unit"
        );
        let roundtrip: PersonaPRStatus = serde_json::from_value(val).unwrap();
        assert_eq!(roundtrip, full);
    }

    #[test]
    fn maintain_response_bundle_outcome_roundtrips_and_legacy_compat() {
        let legacy_json = r#"{
            "disk_bytes_before": 100,
            "disk_bytes_after": 90,
            "packs_before": 2,
            "packs_after": 1,
            "artifacts_swept": 0,
            "artifacts_bytes_swept": 0,
            "commit_graph_written": true,
            "bundle_bytes": 42,
            "bundle_uri": "http://127.0.0.1/o/r/bundles/list",
            "duration_ms": 7
        }"#;
        let legacy: MaintainResponse = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.bundle_outcome.is_none());
        let reencoded = serde_json::to_value(&legacy).unwrap();
        assert!(reencoded.get("bundle_outcome").is_none());

        for (outcome, expected_kind) in [
            (BundleRefreshOutcome::NotRequested {}, "not_requested"),
            (
                BundleRefreshOutcome::Refreshed {
                    bundle_bytes: 42,
                    bundle_uri: "http://127.0.0.1/o/r/bundles/list".into(),
                },
                "refreshed",
            ),
            (
                BundleRefreshOutcome::SkippedBudget {
                    repo_bytes: 2048,
                    limit_bytes: 1024,
                    reclaimed_files: 5,
                    reclaimed_bytes: 999,
                },
                "skipped_budget",
            ),
        ] {
            let mut resp = legacy.clone();
            resp.bundle_outcome = Some(outcome.clone());
            let v = serde_json::to_value(&resp).unwrap();
            assert_eq!(v["bundle_outcome"]["kind"], expected_kind);
            let back: MaintainResponse = serde_json::from_value(v).unwrap();
            assert_eq!(back, resp);
            assert_eq!(back.bundle_outcome, Some(outcome));
        }
    }
}
