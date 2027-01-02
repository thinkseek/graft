//! Trusted policy: `.graft/policy.json` overlay parsing, glob/prefix matching,
//! blast-radius classification, content scanning and the 16-hex-char
//! `policy_hash`.
//!
//! Port of `internal/policy/policy.go`. The hash preimage reproduces Go's
//! `json.Marshal(TrustedPolicy)` exactly (capitalized keys, `null` for empty
//! slices) and is cross-checked against a Go golden vector.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::federation::hex_encode;
use crate::mechanical::{MechanicalStrategy, PathResolution};
use crate::model::{
    CustomScanRule, DEFAULT_MAX_BLOB_BYTES, DEFAULT_MAX_SCAN_BYTES, PolicyVerdict,
    PolicyVerdictKind, RepoConfig,
};
use crate::pattern::Regex;
use crate::push_rbac_verified::{
    GraftPushRbacGraftRole, GraftPushRbacProtectedPathVerdict,
    graft_push_rbac_decide_protected_path,
};

/// Policy parsing error.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PolicyError {
    #[error("invalid policy.json: {0}")]
    InvalidPolicy(String),
}

// ---------------------------------------------------------------------------
// Secret / content rules (hand-rolled; the Go reference uses regexp)
// ---------------------------------------------------------------------------

const SECRET_RULE_IDS: &[&str] = &[
    "github-pat",
    "anthropic-key",
    "openai-key",
    "aws-access-key",
    "private-key-pem",
];

/// Default secret patterns, evaluated in the same order as Go's
/// `defaultSecretRules`.
fn default_secret_rule_id(text: &str) -> Option<&'static str> {
    // github-pat: gh[pousr]_<20+> or github_pat_<20+>
    if has_token(
        text,
        &["ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"],
        20,
        |c| c.is_ascii_alphanumeric() || c == b'_',
    ) {
        return Some(SECRET_RULE_IDS[0]);
    }
    // anthropic-key: sk-ant-<20+>
    if has_token(text, &["sk-ant-"], 20, |c| {
        c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
    }) {
        return Some(SECRET_RULE_IDS[1]);
    }
    // openai-key: sk-proj- / sk-live- <20+>
    if has_token(text, &["sk-proj-", "sk-live-"], 20, |c| {
        c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
    }) {
        return Some(SECRET_RULE_IDS[2]);
    }
    // aws-access-key: AKIA<16 upper/digit>
    if has_aws_key(text) {
        return Some(SECRET_RULE_IDS[3]);
    }
    // private-key-pem
    if has_pem(text) {
        return Some(SECRET_RULE_IDS[4]);
    }
    None
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Find any of `prefixes`, then `min_len` chars accepted by `token_char`,
/// bounded by word boundaries (mirrors the leading/trailing `\b`).
fn has_token<F>(text: &str, prefixes: &[&str], min_len: usize, token_char: F) -> bool
where
    F: Fn(u8) -> bool,
{
    let bytes = text.as_bytes();
    for prefix in prefixes {
        let mut start = 0;
        while let Some(rel) = text[start..].find(prefix) {
            let pos = start + rel;
            let before_ok = pos == 0 || !is_word_byte(bytes[pos - 1]);
            let mut i = pos + prefix.len();
            let token_start = i;
            while i < bytes.len() && token_char(bytes[i]) {
                i += 1;
            }
            let after_ok = i == bytes.len() || !is_word_byte(bytes[i]);
            if before_ok && (i - token_start) >= min_len && after_ok {
                return true;
            }
            start = pos + 1;
        }
    }
    false
}

fn has_aws_key(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut start = 0;
    while let Some(rel) = text[start..].find("AKIA") {
        let pos = start + rel;
        let before_ok = pos == 0 || !is_word_byte(bytes[pos - 1]);
        let mut i = pos + 4;
        let token_start = i;
        while i < bytes.len() && (bytes[i].is_ascii_uppercase() || bytes[i].is_ascii_digit()) {
            i += 1;
        }
        let after_ok = i == bytes.len() || !is_word_byte(bytes[i]);
        // Pattern is exactly 16 then a word boundary.
        if before_ok && (i - token_start) == 16 && after_ok {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn has_pem(text: &str) -> bool {
    let marker = "-----BEGIN ";
    let mut rest = text;
    while let Some(pos) = rest.find(marker) {
        let after = &rest[pos + marker.len()..];
        for kind in ["RSA ", "EC ", "OPENSSH ", "DSA "] {
            if let Some(tail) = after.strip_prefix(kind)
                && tail.starts_with("PRIVATE KEY-----")
            {
                return true;
            }
        }
        if after.starts_with("PRIVATE KEY-----") {
            return true;
        }
        rest = &rest[pos + marker.len()..];
    }
    false
}

// ---------------------------------------------------------------------------
// TrustedPolicy
// ---------------------------------------------------------------------------

/// Default cumulative blast/budget alert thresholds (#28).
pub const DEFAULT_MAX_HOTSPOT_CHANGES: u64 = 2;
pub const DEFAULT_MAX_ACTIVE_TOUCHED_PATHS: u64 = 50;
pub const DEFAULT_MAX_ACTIVE_DELETIONS: u64 = 10;
pub const DEFAULT_MAX_CORE_CHANGES: u64 = 3;

/// Configurable cumulative blast/budget alert thresholds (#28).
/// Zero fields fall back to the documented defaults via [`Self::resolved`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetThresholds {
    #[serde(default)]
    pub max_hotspot_changes: u64,
    #[serde(default)]
    pub max_active_touched_paths: u64,
    #[serde(default)]
    pub max_active_deletions: u64,
    #[serde(default)]
    pub max_core_changes: u64,
}

impl BudgetThresholds {
    #[must_use]
    pub const fn is_default(&self) -> bool {
        self.max_hotspot_changes == 0
            && self.max_active_touched_paths == 0
            && self.max_active_deletions == 0
            && self.max_core_changes == 0
    }

    /// Fill zero thresholds with the documented defaults.
    #[must_use]
    pub const fn resolved(&self) -> Self {
        Self {
            max_hotspot_changes: if self.max_hotspot_changes > 0 {
                self.max_hotspot_changes
            } else {
                DEFAULT_MAX_HOTSPOT_CHANGES
            },
            max_active_touched_paths: if self.max_active_touched_paths > 0 {
                self.max_active_touched_paths
            } else {
                DEFAULT_MAX_ACTIVE_TOUCHED_PATHS
            },
            max_active_deletions: if self.max_active_deletions > 0 {
                self.max_active_deletions
            } else {
                DEFAULT_MAX_ACTIVE_DELETIONS
            },
            max_core_changes: if self.max_core_changes > 0 {
                self.max_core_changes
            } else {
                DEFAULT_MAX_CORE_CHANGES
            },
        }
    }
}

/// Pure data + logic trusted policy (zero IO).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TrustedPolicy {
    pub core_paths: Vec<String>,
    pub protected_paths: Vec<String>,
    pub hotspot_paths: Vec<String>,
    pub generated_globs: Vec<String>,
    pub privacy_literals: Vec<String>,
    pub reject_ai_trailer: bool,
    pub policy_hash: String,
    /// Resolved blob size limit (never zero after [`TrustedPolicy::normalized`]).
    pub max_blob_bytes: u64,
    /// Resolved scan byte budget (never zero after normalization).
    pub max_scan_bytes: u64,
    pub custom_rules: Vec<CustomScanRule>,
    pub scan_exclude_globs: Vec<String>,
    /// Merged, dedup-sorted mandatory check names (#32). Empty preserves the
    /// legacy hash preimage byte-for-byte.
    pub required_checks: Vec<String>,
    /// Trusted-base declared union-sorted manifest paths/globs (#26).
    pub union_sorted_manifests: Vec<String>,
    /// Default action for conflicts on `linguist-generated` paths (#26).
    pub generated_conflict_policy: Option<MechanicalStrategy>,
    /// Cumulative blast/budget alert thresholds (#28). Default (all zeros)
    /// omits the field from the policy hash preimage for legacy compatibility.
    #[serde(default, skip_serializing_if = "BudgetThresholds::is_default")]
    pub budget_thresholds: BudgetThresholds,
}

impl TrustedPolicy {
    /// Fill zero budgets with the documented defaults.
    pub fn normalize_budgets(&mut self) {
        if self.max_blob_bytes == 0 {
            self.max_blob_bytes = DEFAULT_MAX_BLOB_BYTES;
        }
        if self.max_scan_bytes == 0 {
            self.max_scan_bytes = DEFAULT_MAX_SCAN_BYTES;
        }
    }
}

/// A compiled custom scan rule (bounded NFA).
#[derive(Debug, Clone)]
pub struct CompiledCustomRule {
    pub rule: CustomScanRule,
    regex: Regex,
}

impl CompiledCustomRule {
    /// Compile one rule; an invalid pattern returns an error carrying the id.
    pub fn compile(rule: CustomScanRule) -> Result<Self, String> {
        let regex =
            Regex::compile(&rule.pattern).map_err(|e| format!("custom rule {}: {e}", rule.id))?;
        Ok(Self { rule, regex })
    }

    #[must_use]
    pub fn matches(&self, line: &str) -> bool {
        self.regex.is_match(line)
    }
}

/// Compile all custom rules, failing closed on the first invalid pattern.
pub fn compile_custom_rules(rules: &[CustomScanRule]) -> Result<Vec<CompiledCustomRule>, String> {
    rules
        .iter()
        .cloned()
        .map(CompiledCustomRule::compile)
        .collect()
}

/// Named preset of deterministic scan-exclude globs for `.graft/policy.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ScanExcludePreset {
    /// Synthetic keys and fixtures under test directories and test source files.
    TestFixtures {},
    /// Generated snapshot and golden test files.
    GeneratedSnapshots {},
}

impl ScanExcludePreset {
    const TEST_FIXTURES_GLOBS: &'static [&'static str] = &[
        "tests/**",
        "**/tests/**",
        "**/testdata/**",
        "**/fixtures/**",
        "**/__fixtures__/**",
        "**/*_test.rs",
        "**/*_test.go",
        "**/*.test.ts",
        "**/*.spec.ts",
    ];

    const GENERATED_SNAPSHOTS_GLOBS: &'static [&'static str] =
        &["**/__snapshots__/**", "**/*.snap", "**/*.golden"];

    /// Parse a preset name strictly; unknown or empty names fail closed.
    pub fn parse(name: &str) -> Result<Self, PolicyError> {
        match name {
            "test-fixtures" => Ok(Self::TestFixtures {}),
            "generated-snapshots" => Ok(Self::GeneratedSnapshots {}),
            _ => Err(PolicyError::InvalidPolicy(format!(
                "unknown scan_exclude_preset {name:?} (expected \"test-fixtures\" or \"generated-snapshots\")"
            ))),
        }
    }

    /// Canonical wire name of this preset.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TestFixtures {} => "test-fixtures",
            Self::GeneratedSnapshots {} => "generated-snapshots",
        }
    }

    /// Canonical deterministic glob patterns expanded by this preset.
    #[must_use]
    pub const fn globs(self) -> &'static [&'static str] {
        match self {
            Self::TestFixtures {} => Self::TEST_FIXTURES_GLOBS,
            Self::GeneratedSnapshots {} => Self::GENERATED_SNAPSHOTS_GLOBS,
        }
    }
}

fn validate_scan_exclude_presets(presets: &[String]) -> Result<(), PolicyError> {
    for name in presets {
        ScanExcludePreset::parse(name)?;
    }
    Ok(())
}

/// The `.graft/policy.json` overlay. Accepts both the Go field names
/// (`hotspot_paths`) and the spike-facing `hotspots` alias, plus `core_paths`.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct PolicyFile {
    #[serde(default)]
    pub protected_paths: Vec<String>,
    #[serde(default, alias = "hotspots")]
    pub hotspot_paths: Vec<String>,
    #[serde(default)]
    pub core_paths: Vec<String>,
    #[serde(default)]
    pub generated_globs: Vec<String>,
    #[serde(default)]
    pub privacy_literals: Vec<String>,
    #[serde(default)]
    pub max_blob_bytes: u64,
    #[serde(default)]
    pub max_scan_bytes: u64,
    #[serde(default)]
    pub custom_rules: Vec<CustomScanRule>,
    #[serde(default)]
    pub scan_exclude_globs: Vec<String>,
    #[serde(default)]
    pub scan_exclude_presets: Vec<String>,
    /// Mandatory exact-head checks (#32). Merged with `RepoConfig.required_checks`.
    #[serde(default)]
    pub required_checks: Vec<String>,
    /// Paths/globs whose conflicts are resolved as sorted line-set unions.
    #[serde(default, alias = "sorted_union_manifests", alias = "union_manifests")]
    pub union_sorted_manifests: Vec<String>,
    /// Default generated-file conflict action: `take-base` or `regenerate`.
    #[serde(default, alias = "generated_conflicts")]
    pub generated_conflict_policy: Option<MechanicalStrategy>,
    /// Cumulative blast/budget alert thresholds (#28).
    #[serde(default)]
    pub budget_thresholds: BudgetThresholds,
}

/// Parse `.graft/policy.json`. Unknown fields are ignored (Go's overlay
/// `json.Unmarshal` is not `DisallowUnknownFields`).
pub fn parse_policy_file(raw: &str) -> Result<PolicyFile, PolicyError> {
    let pf: PolicyFile =
        serde_json::from_str(raw).map_err(|e| PolicyError::InvalidPolicy(e.to_string()))?;
    validate_scan_exclude_presets(&pf.scan_exclude_presets)?;
    Ok(pf)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictCustomScanRule {
    id: String,
    pattern: String,
    #[serde(default)]
    description: String,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictBudgetThresholds {
    #[serde(default)]
    max_hotspot_changes: u64,
    #[serde(default)]
    max_active_touched_paths: u64,
    #[serde(default)]
    max_active_deletions: u64,
    #[serde(default)]
    max_core_changes: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictPolicyFile {
    #[serde(default)]
    protected_paths: Vec<String>,
    #[serde(default, alias = "hotspots")]
    hotspot_paths: Vec<String>,
    #[serde(default)]
    core_paths: Vec<String>,
    #[serde(default)]
    generated_globs: Vec<String>,
    #[serde(default)]
    privacy_literals: Vec<String>,
    #[serde(default)]
    max_blob_bytes: u64,
    #[serde(default)]
    max_scan_bytes: u64,
    #[serde(default)]
    custom_rules: Vec<StrictCustomScanRule>,
    #[serde(default)]
    scan_exclude_globs: Vec<String>,
    #[serde(default)]
    scan_exclude_presets: Vec<String>,
    #[serde(default)]
    required_checks: Vec<String>,
    #[serde(default, alias = "sorted_union_manifests", alias = "union_manifests")]
    union_sorted_manifests: Vec<String>,
    #[serde(default, alias = "generated_conflicts")]
    generated_conflict_policy: Option<MechanicalStrategy>,
    #[serde(default)]
    budget_thresholds: StrictBudgetThresholds,
}

/// Strictly parse `.graft/policy.json` rejecting unknown top-level and nested
/// fields as well as invalid custom scan rule patterns (#33).
pub fn parse_policy_file_strict(raw: &str) -> Result<PolicyFile, PolicyError> {
    let strict: StrictPolicyFile =
        serde_json::from_str(raw).map_err(|e| PolicyError::InvalidPolicy(e.to_string()))?;
    let custom_rules: Vec<CustomScanRule> = strict
        .custom_rules
        .into_iter()
        .map(|r| CustomScanRule {
            id: r.id,
            pattern: r.pattern,
            description: r.description,
        })
        .collect();
    for r in &custom_rules {
        if r.id.trim().is_empty() {
            return Err(PolicyError::InvalidPolicy(
                "custom_rules entry has empty id".to_string(),
            ));
        }
    }
    compile_custom_rules(&custom_rules).map_err(PolicyError::InvalidPolicy)?;
    validate_scan_exclude_presets(&strict.scan_exclude_presets)?;
    Ok(PolicyFile {
        protected_paths: strict.protected_paths,
        hotspot_paths: strict.hotspot_paths,
        core_paths: strict.core_paths,
        generated_globs: strict.generated_globs,
        privacy_literals: strict.privacy_literals,
        max_blob_bytes: strict.max_blob_bytes,
        max_scan_bytes: strict.max_scan_bytes,
        custom_rules,
        scan_exclude_globs: strict.scan_exclude_globs,
        scan_exclude_presets: strict.scan_exclude_presets,
        required_checks: strict.required_checks,
        union_sorted_manifests: strict.union_sorted_manifests,
        generated_conflict_policy: strict.generated_conflict_policy,
        budget_thresholds: BudgetThresholds {
            max_hotspot_changes: strict.budget_thresholds.max_hotspot_changes,
            max_active_touched_paths: strict.budget_thresholds.max_active_touched_paths,
            max_active_deletions: strict.budget_thresholds.max_active_deletions,
            max_core_changes: strict.budget_thresholds.max_core_changes,
        },
    })
}

/// Build the trusted policy from repo config + trusted-base blobs.
///
/// Mirrors `policy.BuildTrustedPolicy`. The `core_paths` carried inside the
/// JSON overlay are additionally honoured (a superset of the Go overlay,
/// which only reads `schema/core-paths.txt`); Go golden inputs contain no
/// `core_paths` key so hashes remain identical.
#[must_use]
pub fn build_trusted_policy(
    cfg: &RepoConfig,
    core_paths_raw: &str,
    git_attrs_raw: &str,
    overlay_raw: &str,
) -> TrustedPolicy {
    let mut tp = TrustedPolicy {
        core_paths: Vec::new(),
        protected_paths: cfg.protected_paths.clone(),
        hotspot_paths: cfg.hotspot_paths.clone(),
        privacy_literals: cfg.privacy_literals.clone(),
        reject_ai_trailer: cfg.reject_ai_trailer,
        generated_globs: vec![
            "*_gen.go".to_string(),
            "*.pb.go".to_string(),
            "package-lock.json".to_string(),
            "pnpm-lock.yaml".to_string(),
            "Cargo.lock".to_string(),
            "*_baseline.json".to_string(),
        ],
        policy_hash: String::new(),
        max_blob_bytes: cfg.max_blob_bytes,
        max_scan_bytes: cfg.max_scan_bytes,
        custom_rules: cfg.custom_rules.clone(),
        scan_exclude_globs: cfg.scan_exclude_globs.clone(),
        required_checks: cfg.required_checks.clone(),
        union_sorted_manifests: Vec::new(),
        generated_conflict_policy: None,
        budget_thresholds: BudgetThresholds::default(),
    };

    if !core_paths_raw.is_empty() {
        tp.core_paths = parse_line_list(core_paths_raw);
    }
    if !git_attrs_raw.is_empty() {
        tp.generated_globs
            .extend(parse_generated_attrs(git_attrs_raw));
    }
    if !overlay_raw.is_empty()
        && let Ok(ov) = parse_policy_file(overlay_raw)
    {
        tp.protected_paths.extend(ov.protected_paths);
        tp.hotspot_paths.extend(ov.hotspot_paths);
        tp.generated_globs.extend(ov.generated_globs);
        tp.privacy_literals.extend(ov.privacy_literals);
        tp.core_paths.extend(ov.core_paths);
        if ov.max_blob_bytes > 0 {
            tp.max_blob_bytes = ov.max_blob_bytes;
        }
        if ov.max_scan_bytes > 0 {
            tp.max_scan_bytes = ov.max_scan_bytes;
        }
        tp.custom_rules.extend(ov.custom_rules);
        tp.scan_exclude_globs.extend(ov.scan_exclude_globs);
        for preset_name in &ov.scan_exclude_presets {
            if let Ok(preset) = ScanExcludePreset::parse(preset_name) {
                tp.scan_exclude_globs
                    .extend(preset.globs().iter().map(|g| (*g).to_string()));
            }
        }
        tp.required_checks.extend(ov.required_checks);
        tp.union_sorted_manifests.extend(ov.union_sorted_manifests);
        if ov.generated_conflict_policy.is_some() {
            tp.generated_conflict_policy = ov.generated_conflict_policy;
        }
        if !ov.budget_thresholds.is_default() {
            tp.budget_thresholds = ov.budget_thresholds;
        }
    }

    tp.core_paths = dedup_sort(tp.core_paths);
    tp.protected_paths = dedup_sort(tp.protected_paths);
    tp.hotspot_paths = dedup_sort(tp.hotspot_paths);
    tp.generated_globs = dedup_sort(tp.generated_globs);
    tp.scan_exclude_globs = dedup_sort(tp.scan_exclude_globs);
    tp.required_checks = dedup_sort(tp.required_checks);
    tp.union_sorted_manifests = dedup_sort(tp.union_sorted_manifests);
    tp.policy_hash = hash_policy(&tp);
    tp.normalize_budgets();
    tp
}

/// Exact Go `json.Marshal(TrustedPolicy)` preimage then SHA-256[:16].
#[must_use]
pub fn hash_policy(tp: &TrustedPolicy) -> String {
    let preimage = go_policy_preimage(tp);
    let digest = Sha256::digest(preimage.as_bytes());
    hex_encode(&digest)[..16].to_string()
}

/// The exact JSON byte string Go hashes (`PolicyHash` is still empty).
///
/// When `required_checks` is empty the preimage is byte-for-byte the original
/// Go golden form (the field is omitted entirely). When non-empty,
/// `,"RequiredChecks":[...]` is appended inside the object, so ANY change to
/// the required-check set (or to any other hashed field) rotates the hash and
/// invalidates prior attestations.
#[must_use]
pub fn go_policy_preimage(tp: &TrustedPolicy) -> String {
    let mut preimage = format!(
        "{{\"CorePaths\":{},\"ProtectedPaths\":{},\"HotspotPaths\":{},\"GeneratedGlobs\":{},\"PrivacyLiterals\":{},\"RejectAITrailer\":{},\"PolicyHash\":\"\"",
        json_string_slice_or_null(&tp.core_paths),
        json_string_slice_or_null(&tp.protected_paths),
        json_string_slice_or_null(&tp.hotspot_paths),
        json_string_slice_or_null(&tp.generated_globs),
        json_string_slice_or_null(&tp.privacy_literals),
        tp.reject_ai_trailer
    );
    if !tp.required_checks.is_empty() {
        preimage.push_str(",\"RequiredChecks\":");
        preimage.push_str(&json_string_slice_or_null(&tp.required_checks));
    }
    if !tp.union_sorted_manifests.is_empty() {
        preimage.push_str(",\"UnionSortedManifests\":");
        preimage.push_str(&json_string_slice_or_null(&tp.union_sorted_manifests));
    }
    if let Some(strategy) = tp.generated_conflict_policy {
        preimage.push_str(",\"GeneratedConflictPolicy\":");
        preimage.push_str(&serde_json::to_string(&strategy).expect("strategy serializes"));
    }
    if !tp.budget_thresholds.is_default() {
        preimage.push_str(",\"BudgetThresholds\":");
        preimage.push_str(
            &serde_json::to_string(&tp.budget_thresholds).expect("budget thresholds serialize"),
        );
    }
    if !tp.scan_exclude_globs.is_empty() {
        preimage.push_str(",\"ScanExcludeGlobs\":");
        preimage.push_str(&json_string_slice_or_null(&tp.scan_exclude_globs));
    }
    preimage.push('}');
    preimage
}

fn json_string_slice_or_null(items: &[String]) -> String {
    if items.is_empty() {
        return "null".to_string();
    }
    let mut out = String::from("[");
    for (i, s) in items.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&crate::federation::go_json_string(s));
    }
    out.push(']');
    out
}

// ---------------------------------------------------------------------------
// Blast analysis / evaluation
// ---------------------------------------------------------------------------

/// Blast-radius summary.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlastSummary {
    pub modules: Vec<String>,
    pub core_paths: Vec<String>,
    pub protected_paths: Vec<String>,
    pub hotspot_hits: Vec<String>,
}

/// Classify one changed path into a blast module.
#[must_use]
pub fn classify_module(p: &str) -> String {
    let trimmed = p.strip_prefix("./").unwrap_or(p);
    let parts: Vec<&str> = trimmed.split('/').collect();
    if parts.len() == 1 {
        return "(root)".to_string();
    }
    if parts.len() >= 3 && parts[0] == "server" && parts[1] == "internal" {
        return format!("server/internal/{}", parts[2]);
    }
    if parts.len() >= 3 && parts[0] == "web" && parts[1] == "src" {
        return format!("web/src/{}", parts[2]);
    }
    if parts.len() >= 2 {
        return format!("{}/{}", parts[0], parts[1]);
    }
    parts[0].to_string()
}

/// Analyze blast radius for a set of touched paths.
#[must_use]
pub fn analyze_blast(tp: &TrustedPolicy, paths: &[String]) -> BlastSummary {
    let mut bs = BlastSummary::default();
    let mut mod_set = std::collections::BTreeSet::new();
    for p in paths {
        mod_set.insert(classify_module(p));
        if matches_any_prefix_or_glob(p, &tp.core_paths) {
            bs.core_paths.push(p.clone());
        }
        if matches_any_prefix_or_glob(p, &tp.protected_paths) {
            bs.protected_paths.push(p.clone());
        }
        if matches_any_prefix_or_glob(p, &tp.hotspot_paths) {
            bs.hotspot_hits.push(p.clone());
        }
    }
    bs.modules = mod_set.into_iter().collect();
    bs.core_paths = dedup_sort(bs.core_paths);
    bs.protected_paths = dedup_sort(bs.protected_paths);
    bs.hotspot_hits = dedup_sort(bs.hotspot_hits);
    bs
}

/// Every conflict path has a declared deterministic strategy; anything else
/// is never auto-resolved (generated files default to `take-base`).
#[must_use]
pub fn is_mechanical_only(tp: &TrustedPolicy, paths: &[String]) -> bool {
    classify_conflicts(tp, paths).is_some()
}

/// Strategy for a single conflict path: explicit map, manifest list, then
/// generated globs (per-glob override -> repo action -> safe base default).
#[must_use]
pub fn conflict_strategy(tp: &TrustedPolicy, path: &str) -> Option<MechanicalStrategy> {
    if matches_any_prefix_or_glob(path, &tp.union_sorted_manifests) {
        return Some(MechanicalStrategy::SortedLinesUnion);
    }
    if matches_any_prefix_or_glob(path, &tp.generated_globs) {
        return Some(
            tp.generated_conflict_policy
                .unwrap_or(MechanicalStrategy::TakeBase),
        );
    }
    None
}

/// Classify every conflict path; `None` (fail closed) when empty or uncovered.
#[must_use]
pub fn classify_conflicts(tp: &TrustedPolicy, paths: &[String]) -> Option<Vec<PathResolution>> {
    if paths.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        let strategy = conflict_strategy(tp, path)?;
        out.push(PathResolution {
            path: path.clone(),
            strategy,
        });
    }
    Some(out)
}

/// CP path-policy evaluation.
///
/// `protected_authorized` is true only when the server-authenticated principal
/// holds `Role::Maintainer`+ or presented a valid one-time, exact-head approval
/// token consumed by the Control Plane. The legacy `-o allow-protected=true`
/// push option is intentionally never consulted here.
#[must_use]
pub fn evaluate_path_policy(
    tp: &TrustedPolicy,
    touched_paths: &[String],
    protected_authorized: bool,
) -> PolicyVerdict {
    let blast = analyze_blast(tp, touched_paths);
    let caller = if protected_authorized {
        GraftPushRbacGraftRole::Maintainer
    } else {
        GraftPushRbacGraftRole::Write
    };
    let gate =
        graft_push_rbac_decide_protected_path(!blast.protected_paths.is_empty(), caller, false);
    if gate == GraftPushRbacProtectedPathVerdict::RejectProtectedUnauthorized {
        return PolicyVerdict {
            kind: PolicyVerdictKind::Reject,
            code: "protected_path".to_string(),
            rule_id: "trusted-base-guard".to_string(),
            summary: format!(
                "push modifies protected gate/constitution paths ({}); \
                 this requires a server-authenticated maintainer/admin role or a \
                 valid one-time approval token issued via \
                 POST /api/v1/repos/{{owner}}/{{repo}}/approvals bound to the exact \
                 ref and head_oid; -o allow-protected=true is no longer honored",
                blast.protected_paths.join(", ")
            ),
            paths: blast.protected_paths,
            warnings: Vec::new(),
            core_paths: Vec::new(),
            blast_modules: Vec::new(),
            hotspot_hits: Vec::new(),
            policy_hash: tp.policy_hash.clone(),
        };
    }
    let mut v = PolicyVerdict {
        kind: PolicyVerdictKind::Allow,
        core_paths: blast.core_paths,
        blast_modules: blast.modules,
        hotspot_hits: blast.hotspot_hits,
        policy_hash: tp.policy_hash.clone(),
        ..PolicyVerdict::empty()
    };
    if !v.core_paths.is_empty() {
        v.warnings.push(format!(
            "core-paths touched ({}): strict core review required",
            v.core_paths.join(", ")
        ));
    }
    if !v.hotspot_hits.is_empty() {
        v.warnings.push(format!(
            "shared budget/ratchet hotspots touched: {}",
            v.hotspot_hits.join(", ")
        ));
    }
    v
}

// ---------------------------------------------------------------------------
// Content scanning
// ---------------------------------------------------------------------------

/// Content scan finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentFinding {
    pub allowed: bool,
    pub code: String,
    pub rule_id: String,
    pub summary: String,
    pub paths: Vec<String>,
}

impl ContentFinding {
    fn allow() -> Self {
        Self {
            allowed: true,
            code: String::new(),
            rule_id: String::new(),
            summary: String::new(),
            paths: Vec::new(),
        }
    }
}

/// Scan commit messages and added diff lines.
#[must_use]
pub fn scan_content(
    commit_msgs: &str,
    unified_diff: &str,
    privacy_literals: &[String],
    reject_ai_trailer: bool,
) -> ContentFinding {
    if !commit_msgs.is_empty() {
        if let Some(rule_id) = match_secret(commit_msgs, privacy_literals) {
            return ContentFinding {
                allowed: false,
                code: "privacy_violation".to_string(),
                rule_id: rule_id.to_string(),
                summary: format!("commit message matched secret/privacy rule: {rule_id}"),
                paths: Vec::new(),
            };
        }
        if reject_ai_trailer && ai_trailer_matches(commit_msgs) {
            return ContentFinding {
                allowed: false,
                code: "ai_trailer".to_string(),
                rule_id: "zero-co-author-trailer".to_string(),
                summary:
                    "commit message contains forbidden AI attribution / Co-Authored-By trailer"
                        .to_string(),
                paths: Vec::new(),
            };
        }
    }

    let mut scanner = UnifiedDiffScanner::new();
    for line in unified_diff.split('\n') {
        if let Some(added) = scanner.feed(line)
            && let Some(rule_id) = match_secret(added, privacy_literals)
        {
            let cur_file = scanner.current_file().to_string();
            return ContentFinding {
                allowed: false,
                code: "privacy_violation".to_string(),
                rule_id: rule_id.to_string(),
                summary: format!(
                    "added content matched secret/privacy rule {rule_id} in {cur_file}"
                ),
                paths: vec![cur_file],
            };
        }
    }
    ContentFinding::allow()
}

/// Streaming unified-diff line classifier shared by CP policy scanning and DP
/// quarantine diff scanning.
///
/// Tracks hunk old/new line counts so added lines that happen to start with
/// `+++ b/...`, `diff --git`, etc. inside a hunk are always returned as
/// content, never mistaken for file headers. Only lines outside a hunk's
/// counted body update the current file path from unified-diff headers.
pub struct UnifiedDiffScanner {
    cur_file: String,
    in_hunk: bool,
    header_context: HeaderContext,
    hunk_old: Option<usize>,
    hunk_new: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderContext {
    None,
    DiffHeader,
    MinusHeader,
}

impl Default for UnifiedDiffScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl UnifiedDiffScanner {
    /// Create a fresh scanner with no current file.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cur_file: String::new(),
            in_hunk: false,
            header_context: HeaderContext::None,
            hunk_old: None,
            hunk_new: None,
        }
    }

    /// Current file path being scanned.
    #[must_use]
    pub fn current_file(&self) -> &str {
        &self.cur_file
    }

    /// Feed one unified-diff line. Returns `Some(added_content)` (the line
    /// without its leading `+`) when the line is an added content line that
    /// must be scanned.
    pub fn feed<'a>(&mut self, raw_line: &'a str) -> Option<&'a str> {
        let line = raw_line.strip_suffix('\n').unwrap_or(raw_line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if self.in_hunk {
            if let Some(rest) = line.strip_prefix('+') {
                if let Some(n) = self.hunk_new.as_mut() {
                    *n = n.saturating_sub(1);
                }
                if self.hunk_old == Some(0) && self.hunk_new == Some(0) {
                    self.in_hunk = false;
                    self.hunk_old = None;
                    self.hunk_new = None;
                }
                return Some(rest);
            }
            if line.starts_with('-') {
                if let Some(o) = self.hunk_old.as_mut() {
                    *o = o.saturating_sub(1);
                }
            } else if line.starts_with(' ') {
                if let Some(o) = self.hunk_old.as_mut() {
                    *o = o.saturating_sub(1);
                }
                if let Some(n) = self.hunk_new.as_mut() {
                    *n = n.saturating_sub(1);
                }
            } else if line.starts_with('\\') {
                return None;
            } else if self.hunk_old.is_some() {
                self.in_hunk = false;
                self.hunk_old = None;
                self.hunk_new = None;
            }
            if self.hunk_old == Some(0) && self.hunk_new == Some(0) {
                self.in_hunk = false;
                self.hunk_old = None;
                self.hunk_new = None;
            }
            if self.in_hunk {
                return None;
            }
        }
        if line.starts_with("diff --git ") {
            self.header_context = HeaderContext::DiffHeader;
            return None;
        }
        if line.starts_with("@@ ") {
            let counts = parse_hunk_counts(line);
            self.hunk_old = counts.map(|(o, _)| o);
            self.hunk_new = counts.map(|(_, n)| n);
            self.in_hunk = true;
            self.header_context = HeaderContext::None;
            return None;
        }
        if line.starts_with("--- ") {
            self.header_context = HeaderContext::MinusHeader;
            return None;
        }
        if let Some(rest) = line.strip_prefix("+++ ") {
            let in_header = self.header_context != HeaderContext::None;
            match parse_plus_header(rest) {
                Some(path) => {
                    if path == "/dev/null" {
                        self.cur_file.clear();
                    } else {
                        let stripped = path.strip_prefix("b/").unwrap_or(path.as_str());
                        if stripped.is_empty() {
                            self.cur_file.clear();
                        } else {
                            self.cur_file = stripped.to_string();
                        }
                    }
                }
                // Fail closed: an unparseable `+++ ` header must never retain
                // a previous excluded path in `cur_file`.
                None => self.cur_file.clear(),
            }
            if in_header {
                self.header_context = HeaderContext::None;
                return None;
            }
            // Headerless fragment: record the file hint but keep scanning the
            // line as added content so embedded secrets are never skipped.
        }
        if !line.starts_with("index ")
            && !line.starts_with("new file mode ")
            && !line.starts_with("deleted file mode ")
            && !line.starts_with("old mode ")
            && !line.starts_with("new mode ")
            && !line.starts_with("rename ")
            && !line.starts_with("similarity ")
            && !line.starts_with("dissimilarity ")
            && !line.starts_with("copy ")
        {
            self.header_context = HeaderContext::None;
        }
        line.strip_prefix('+')
    }
}

/// Parse the path portion of a `+++ ` diff header, supporting Git's C-style
/// quoted paths (`+++ "b/escaped\"name"`), unquoted `b/<path>`, and
/// `/dev/null`. Returns `None` when the header is malformed.
fn parse_plus_header(rest: &str) -> Option<String> {
    let rest = rest.strip_suffix('\r').unwrap_or(rest);
    if rest.starts_with('"') {
        return unquote_git_path(rest);
    }
    let path = rest.split('\t').next().unwrap_or(rest);
    if path.is_empty() {
        None
    } else {
        Some(path.to_string())
    }
}

/// Decode a Git C-quoted path string. Supports `\\`, `\"`, `\t`, `\n`, `\r`,
/// `\b`, `\f`, `\v`, `\a`, and `\NNN` octal byte escapes (UTF-8 bytes).
/// Fails closed on malformed escapes, trailing garbage, or invalid UTF-8.
fn unquote_git_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let suffix = &raw[i + 1..];
                if !suffix.is_empty() && !suffix.starts_with('\t') {
                    return None;
                }
                return String::from_utf8(out).ok();
            }
            b'\\' => {
                i += 1;
                let esc = *bytes.get(i)?;
                match esc {
                    b'\\' => out.push(b'\\'),
                    b'"' => out.push(b'"'),
                    b't' => out.push(b'\t'),
                    b'n' => out.push(b'\n'),
                    b'r' => out.push(b'\r'),
                    b'b' => out.push(0x08),
                    b'f' => out.push(0x0c),
                    b'v' => out.push(0x0b),
                    b'a' => out.push(0x07),
                    b'0'..=b'7' => {
                        let d1 = *bytes.get(i + 1)?;
                        let d2 = *bytes.get(i + 2)?;
                        if !(b'0'..=b'7').contains(&d1) || !(b'0'..=b'7').contains(&d2) {
                            return None;
                        }
                        let val = (u16::from(esc - b'0') << 6)
                            | (u16::from(d1 - b'0') << 3)
                            | u16::from(d2 - b'0');
                        if val > 0xff {
                            return None;
                        }
                        out.push(val as u8);
                        i += 2;
                    }
                    _ => return None,
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    None
}

fn parse_hunk_counts(header: &str) -> Option<(usize, usize)> {
    let body = header.strip_prefix("@@ ")?.split(" @@").next()?;
    let mut parts = body.split_whitespace();
    let old = parts.next()?.strip_prefix('-')?;
    let new = parts.next()?.strip_prefix('+')?;
    let parse_cnt = |spec: &str| {
        spec.split_once(',')
            .map_or(Some(1), |(_, c)| c.parse::<usize>().ok())
    };
    Some((parse_cnt(old)?, parse_cnt(new)?))
}

fn match_secret(text: &str, literals: &[String]) -> Option<&'static str> {
    if let Some(id) = default_secret_rule_id(text) {
        return Some(id);
    }
    for lit in literals {
        if !lit.is_empty() && text.contains(lit) {
            return Some("private-literal");
        }
    }
    None
}

/// Public secret/privacy detection used by the streaming quarantine scanner.
/// Returns the stable rule id (built-in rule name or `private-literal`).
#[must_use]
pub fn secret_rule_id(text: &str, literals: &[String]) -> Option<&'static str> {
    match_secret(text, literals)
}

/// Public AI-trailer detection used by the streaming scanner.
#[must_use]
pub fn ai_trailer_present(text: &str) -> bool {
    ai_trailer_matches(text)
}

fn ai_trailer_matches(text: &str) -> bool {
    for raw_line in text.split('\n') {
        let line = raw_line.trim_start();
        let lower = line.to_lowercase();
        if let Some(rest) = lower.strip_prefix("co-authored-by:") {
            // The gate is the "zero-co-author-trailer" policy: once
            // `reject_ai_trailer` is enabled, ANY non-empty attribution
            // trailer is forbidden (known AI vendors and arbitrary bots such
            // as EvilBot alike).
            if !rest.trim().is_empty() {
                return true;
            }
        }
        if let Some(after) = lower.strip_prefix("generated with")
            && after.bytes().next().is_none_or(|b| !is_word_byte(b))
        {
            return true;
        }
    }
    false
}

// ---------------------------------------------------------------------------
// Parsing helpers
// ---------------------------------------------------------------------------

/// Parse a line list (`path [extra...]` first field; `#` comments).
#[must_use]
pub fn parse_line_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(first) = line.split_whitespace().next() {
            out.push(first.to_string());
        }
    }
    out
}

/// Parse `.gitattributes` lines carrying `linguist-generated=true` /
/// `linguist-generated `.
#[must_use]
pub fn parse_generated_attrs(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in raw.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if (line.contains("linguist-generated=true") || line.contains("linguist-generated "))
            && let Some(first) = line.split_whitespace().next()
        {
            out.push(first.to_string());
        }
    }
    out
}

/// Dedup (keeping first) then sort; empty input yields an empty vec.
#[must_use]
pub fn dedup_sort(input: Vec<String>) -> Vec<String> {
    if input.is_empty() {
        return Vec::new();
    }
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for s in input {
        if s.is_empty() || !seen.insert(s.clone()) {
            continue;
        }
        out.push(s);
    }
    out.sort();
    out
}

// ---------------------------------------------------------------------------
// Prefix / glob matching (Go `path` semantics, slash separator)
// ---------------------------------------------------------------------------

/// Match a path against prefix rules and globs.
#[must_use]
pub fn matches_any_prefix_or_glob(p: &str, rules: &[String]) -> bool {
    let base = go_path_base(p);
    for r in rules {
        if r.is_empty() {
            continue;
        }
        if r.ends_with('/') {
            if p.starts_with(r.as_str()) {
                return true;
            }
            continue;
        }
        if p == r || p.starts_with(&format!("{r}/")) {
            return true;
        }
        if r.contains("**") {
            if path_match_impl(r, p, true) {
                return true;
            }
            continue;
        }
        if path_match(r, p) {
            return true;
        }
        if path_match(r, &base) {
            return true;
        }
    }
    false
}

/// Go `path.Base` (always slash-separated).
#[must_use]
pub fn go_path_base(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let mut s = p;
    while s.len() > 1 && s.ends_with('/') {
        s = &s[..s.len() - 1];
    }
    if s == "/" {
        return "/".to_string();
    }
    match s.rfind('/') {
        Some(i) => s[i + 1..].to_string(),
        None => s.to_string(),
    }
}

/// Faithful subset of Go `path.Match`: `*` (no `/`), `?` (no `/`), `[...]`.
///
/// Implemented with an iterative O(pattern_len × name_len) DP so adversarial
/// patterns like many `*a` groups can never trigger exponential backtracking.
#[must_use]
pub fn path_match(pattern: &str, name: &str) -> bool {
    path_match_impl(pattern, name, false)
}

fn path_match_impl(pattern: &str, name: &str, allow_globstar: bool) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let Some(tokens) = parse_path_match_tokens(&p, allow_globstar) else {
        return false;
    };
    let n: Vec<char> = name.chars().collect();
    let mut prev = vec![false; n.len() + 1];
    prev[0] = true;
    for tok in &tokens {
        let mut cur = vec![false; n.len() + 1];
        match tok {
            PathMatchTok::DoubleStar => {
                for j in 0..=n.len() {
                    cur[j] = prev[j] || (j > 0 && cur[j - 1]);
                }
            }
            PathMatchTok::DoubleStarSlash => {
                let mut seen_prev = false;
                for j in 0..=n.len() {
                    if prev[j] {
                        if j == 0 || n[j - 1] == '/' {
                            cur[j] = true;
                        }
                        seen_prev = true;
                    }
                    if seen_prev && j > 0 && n[j - 1] == '/' {
                        cur[j] = true;
                    }
                }
            }
            PathMatchTok::Star => {
                cur[0] = prev[0];
                for j in 1..=n.len() {
                    cur[j] = prev[j] || (cur[j - 1] && n[j - 1] != '/');
                }
            }
            PathMatchTok::Any => {
                for j in 1..=n.len() {
                    cur[j] = prev[j - 1] && n[j - 1] != '/';
                }
            }
            PathMatchTok::Class { ranges, negated } => {
                for j in 1..=n.len() {
                    let ch = n[j - 1];
                    let mut hit = false;
                    for &(lo, hi) in ranges {
                        if ch >= lo && ch <= hi {
                            hit = true;
                            break;
                        }
                    }
                    let ok = if *negated { !hit } else { hit };
                    cur[j] = prev[j - 1] && ch != '/' && ok;
                }
            }
            PathMatchTok::Literal(pc) => {
                for j in 1..=n.len() {
                    cur[j] = prev[j - 1] && n[j - 1] == *pc;
                }
            }
        }
        prev = cur;
    }
    prev[n.len()]
}

enum PathMatchTok {
    DoubleStar,
    DoubleStarSlash,
    Star,
    Any,
    Literal(char),
    Class {
        ranges: Vec<(char, char)>,
        negated: bool,
    },
}

fn parse_path_match_tokens(p: &[char], allow_globstar: bool) -> Option<Vec<PathMatchTok>> {
    let mut tokens = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        if allow_globstar && p[i] == '*' && p.get(i + 1) == Some(&'*') {
            if p.get(i + 2) == Some(&'/') {
                tokens.push(PathMatchTok::DoubleStarSlash);
                i += 3;
            } else {
                tokens.push(PathMatchTok::DoubleStar);
                i += 2;
            }
            continue;
        }
        match p[i] {
            '*' => {
                tokens.push(PathMatchTok::Star);
                i += 1;
            }
            '?' => {
                tokens.push(PathMatchTok::Any);
                i += 1;
            }
            '[' => {
                let (tok, next) = parse_path_class(p, i)?;
                tokens.push(tok);
                i = next;
            }
            c => {
                tokens.push(PathMatchTok::Literal(c));
                i += 1;
            }
        }
    }
    Some(tokens)
}

fn parse_path_class(p: &[char], start: usize) -> Option<(PathMatchTok, usize)> {
    let mut j = start + 1;
    let mut negated = false;
    if j < p.len() && (p[j] == '^' || p[j] == '!') {
        negated = true;
        j += 1;
    }
    let mut ranges = Vec::new();
    while j < p.len() {
        if p[j] == ']' {
            return Some((PathMatchTok::Class { ranges, negated }, j + 1));
        }
        if j + 2 < p.len() && p[j + 1] == '-' && p[j + 2] != ']' {
            ranges.push((p[j], p[j + 2]));
            j += 3;
        } else {
            ranges.push((p[j], p[j]));
            j += 1;
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Small model constructor helpers (keep evaluate_path_policy readable)
// ---------------------------------------------------------------------------

impl PolicyVerdict {
    fn empty() -> Self {
        Self {
            kind: PolicyVerdictKind::Allow,
            code: String::new(),
            rule_id: String::new(),
            summary: String::new(),
            paths: Vec::new(),
            warnings: Vec::new(),
            core_paths: Vec::new(),
            blast_modules: Vec::new(),
            hotspot_hits: Vec::new(),
            policy_hash: String::new(),
        }
    }
}

// Re-exported Go-compatible string quoting lives in `federation::go_json_string`.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{RepoConfig, RepoModeKind};

    fn cfg() -> RepoConfig {
        RepoConfig {
            owner: "nwverse".into(),
            name: "graft".into(),
            description: String::new(),
            data_plane_node_id: String::new(),
            default_branch: "main".into(),
            mode: RepoModeKind::Primary,
            upstream_url: String::new(),
            mirror_url: String::new(),
            bundle_uri: String::new(),
            bundle_access: crate::model::BundleAccess::default(),
            github_webhook_secret: String::new(),
            hide_ref_prefixes: Vec::new(),
            protected_paths: vec!["docs/SUPER_RULES.md".into(), ".github/".into()],
            hotspot_paths: vec!["web/package-lock.json".into()],
            privacy_literals: vec!["literal-secret-XYZ".into()],
            reject_ai_trailer: false,
            lease_enforcement: crate::model::LeaseEnforcement::WarnOnly {},
            max_blob_bytes: 0,
            max_scan_bytes: 0,
            custom_rules: Vec::new(),
            scan_exclude_globs: Vec::new(),
            required_checks: Vec::new(),
            github_repo: String::new(),
            github_api_base: String::new(),
            closed_change_retention_seconds: 0,
            created_at: crate::model::Timestamp::default(),
        }
    }

    #[test]
    fn go_policy_hash_min_vector_matches() {
        // Go golden vector: zero-value config except RejectAITrailer=true,
        // empty core/attrs/overlay -> empty slices hash as `null`.
        let mut c = RepoConfig::new("nwverse", "graft", None);
        c.reject_ai_trailer = true;
        let tp = build_trusted_policy(&c, "", "", "");
        assert_eq!(tp.policy_hash, "a6591081adbbbdfe");
        assert_eq!(
            go_policy_preimage(&tp),
            "{\"CorePaths\":null,\"ProtectedPaths\":null,\"HotspotPaths\":null,\
\"GeneratedGlobs\":[\"*.pb.go\",\"*_baseline.json\",\"*_gen.go\",\"Cargo.lock\",\
\"package-lock.json\",\"pnpm-lock.yaml\"],\"PrivacyLiterals\":null,\
\"RejectAITrailer\":true,\"PolicyHash\":\"\"}"
        );
    }

    #[test]
    fn go_policy_hash_rich_vector_matches() {
        let c = cfg();
        let core = "# comment\nschema/core-paths.txt\n\nserver/internal/foo\n";
        let attrs = "*.pb.go linguist-generated=true\n*.go linguist-generated=false\n";
        let overlay = r#"{"protected_paths":["scripts/hooks/"],"hotspot_paths":["docs/README.md"],"generated_globs":["zz_gen.go"],"privacy_literals":["ov-lit"]}"#;
        let tp = build_trusted_policy(&c, core, attrs, overlay);
        assert_eq!(tp.policy_hash, "3199d662392be8fb");
        let expected = "{\"CorePaths\":[\"schema/core-paths.txt\",\"server/internal/foo\"],\
\"ProtectedPaths\":[\".github/\",\"docs/SUPER_RULES.md\",\"scripts/hooks/\"],\
\"HotspotPaths\":[\"docs/README.md\",\"web/package-lock.json\"],\
\"GeneratedGlobs\":[\"*.pb.go\",\"*_baseline.json\",\"*_gen.go\",\"Cargo.lock\",\
\"package-lock.json\",\"pnpm-lock.yaml\",\"zz_gen.go\"],\
\"PrivacyLiterals\":[\"literal-secret-XYZ\",\"ov-lit\"],\
\"RejectAITrailer\":false,\"PolicyHash\":\"\"}"
            .replace('\n', "");
        assert_eq!(go_policy_preimage(&tp), expected);
    }

    #[test]
    fn required_checks_merge_dedup_and_invalidate_hash() {
        let mut c = cfg();
        c.required_checks = vec!["lint".into(), "unit".into(), "unit".into()];
        let tp_cfg = build_trusted_policy(&c, "", "", "");
        // Dedup + sort.
        assert_eq!(tp_cfg.required_checks, vec!["lint", "unit"]);
        let pre = go_policy_preimage(&tp_cfg);
        assert!(
            pre.ends_with(",\"PolicyHash\":\"\",\"RequiredChecks\":[\"lint\",\"unit\"]}"),
            "unexpected preimage tail: {pre}"
        );

        // Adding the same checks via the overlay merges (no duplicates).
        let overlay = r#"{"required_checks":["unit","build"]}"#;
        let tp_ov = build_trusted_policy(&c, "", "", overlay);
        assert_eq!(tp_ov.required_checks, vec!["build", "lint", "unit"]);
        assert_ne!(tp_ov.policy_hash, tp_cfg.policy_hash);

        // Any required-check change rotates the hash.
        let mut c2 = cfg();
        c2.required_checks = vec!["unit".into()];
        let tp2 = build_trusted_policy(&c2, "", "", "");
        assert_ne!(tp2.policy_hash, tp_cfg.policy_hash);
    }

    #[test]
    fn glob_and_prefix_matching() {
        let rules = vec![
            ".github/".to_string(),
            "schema/core-paths.txt".to_string(),
            "*.pb.go".to_string(),
            "web/src/".to_string(),
        ];
        assert!(matches_any_prefix_or_glob(
            ".github/workflows/ci.yml",
            &rules
        ));
        assert!(matches_any_prefix_or_glob("schema/core-paths.txt", &rules));
        assert!(matches_any_prefix_or_glob("server/foo.pb.go", &rules)); // basename glob
        assert!(matches_any_prefix_or_glob("web/src/x.ts", &rules));
        assert!(!matches_any_prefix_or_glob("docs/README.md", &rules));
        // Exact file rule does not prefix-match unrelated siblings oddly; it
        // DOES match r+"/" under the file path (Go behavior).
        assert!(path_match("*.go", "foo.go"));
        assert!(!path_match("*.go", "a/b.go")); // star does not cross /
        assert!(path_match("**".replace("**", "*").as_str(), "x")); // sanity
    }

    #[test]
    fn path_match_stays_linear_on_adversarial_star_pattern() {
        let pattern = "*a".repeat(20);
        let name = format!("{}b", "a".repeat(40));
        let start = std::time::Instant::now();
        assert!(!path_match(&pattern, &name));
        assert!(start.elapsed() < std::time::Duration::from_millis(5));
        assert!(path_match("file[0-9]?.txt", "file7x.txt"));
        assert!(!path_match("file[!0-9].txt", "file5.txt"));
        assert!(path_match("a*b*c", "axxxbxxxc"));
    }

    #[test]
    fn classify_module_matches_go() {
        assert_eq!(classify_module("README.md"), "(root)");
        assert_eq!(
            classify_module("./server/internal/foo/bar.go"),
            "server/internal/foo"
        );
        assert_eq!(
            classify_module("web/src/components/x.ts"),
            "web/src/components"
        );
        assert_eq!(classify_module("cmd/graft/main.go"), "cmd/graft");
    }

    #[test]
    fn evaluate_rejects_protected_and_warns() {
        let c = cfg();
        let tp = build_trusted_policy(&c, "schema/core-paths.txt\n", "", "");
        let verdict = evaluate_path_policy(&tp, &["docs/SUPER_RULES.md".to_string()], false);
        assert_eq!(verdict.kind, PolicyVerdictKind::Reject);
        assert_eq!(verdict.code, "protected_path");
        assert_eq!(verdict.rule_id, "trusted-base-guard");
        assert_eq!(verdict.policy_hash, tp.policy_hash);

        let allowed = evaluate_path_policy(&tp, &["docs/SUPER_RULES.md".to_string()], true);
        assert_eq!(allowed.kind, PolicyVerdictKind::Allow);

        let core = evaluate_path_policy(&tp, &["schema/core-paths.txt".to_string()], false);
        assert_eq!(core.kind, PolicyVerdictKind::Allow);
        assert!(core.warnings[0].contains("core-paths touched"));
        assert_eq!(core.core_paths, vec!["schema/core-paths.txt".to_string()]);
    }

    #[test]
    fn mechanical_only_detects_generated() {
        let c = cfg();
        let tp = build_trusted_policy(&c, "", "", "");
        assert!(is_mechanical_only(&tp, &["foo.pb.go".to_string()]));
        assert!(is_mechanical_only(&tp, &["Cargo.lock".to_string()]));
        assert!(!is_mechanical_only(&tp, &["main.go".to_string()]));
        assert!(!is_mechanical_only(&tp, &[]));
    }

    #[test]
    fn policy_file_parses_hotspots_alias_and_core_paths() {
        let raw = r#"{"protected_paths":["a.md"],"hotspots":["h.ts"],"core_paths":["c.txt"]}"#;
        let pf = parse_policy_file(raw).unwrap();
        assert_eq!(pf.hotspot_paths, vec!["h.ts".to_string()]);
        assert_eq!(pf.core_paths, vec!["c.txt".to_string()]);
        assert_eq!(pf.protected_paths, vec!["a.md".to_string()]);

        let c = cfg();
        let tp = build_trusted_policy(
            &c,
            "",
            "",
            r#"{"protected_paths":["a.md"],"hotspots":["h.ts"],"core_paths":["c.txt"]}"#,
        );
        assert!(tp.core_paths.contains(&"c.txt".to_string()));
        assert!(tp.hotspot_paths.contains(&"h.ts".to_string()));
        assert_eq!(tp.policy_hash.len(), 16);
    }

    #[test]
    fn secret_scanning_catches_real_shapes() {
        let cases = [
            ["ghp", "_0123456789abcdef0123456789abcdef"].concat(),
            ["github_pat", "_0123456789abcdef0123456789"].concat(),
            ["sk-ant", "-api03-0123456789abcdef0123456789"].concat(),
            ["sk-proj", "-0123456789abcdef0123456789"].concat(),
            ["AKIA", "IOSFODNN7EXAMPLE"].concat(),
            ["-----", "BEGIN RSA ", "PRIVATE ", "KEY-----\nMII..."].concat(),
        ];
        for c in &cases {
            assert!(default_secret_rule_id(c).is_some(), "missed: {c}");
        }
        assert!(default_secret_rule_id("just a normal sentence").is_none());
        // AWS key must be exactly 16 chars after AKIA with boundary.
        assert!(default_secret_rule_id(&cases[4]).is_some());
    }

    #[test]
    fn scan_content_detects_literal_and_ai_trailer_in_diff() {
        let f = scan_content(
            "commit",
            "+++ b/x.go\n+password = \"literal-secret-XYZ\"\n",
            &["literal-secret-XYZ".to_string()],
            false,
        );
        assert!(!f.allowed);
        assert_eq!(f.rule_id, "private-literal");
        assert_eq!(f.paths, vec!["x.go".to_string()]);

        let ai = scan_content("feat: thing\n\nCo-Authored-By: Claude <n@x>", "", &[], true);
        assert!(!ai.allowed);
        assert_eq!(ai.code, "ai_trailer");

        let ok = scan_content("normal", "+++ b/a\n+hi\n", &[], true);
        assert!(ok.allowed);
    }

    #[test]
    fn budget_thresholds_preserve_legacy_hash_and_rotate_when_configured() {
        let c = cfg();
        let legacy = build_trusted_policy(&c, "", "", "");
        let default_ov = build_trusted_policy(&c, "", "", r#"{"budget_thresholds":{}}"#);
        assert_eq!(legacy.policy_hash, default_ov.policy_hash);
        assert_eq!(
            default_ov.budget_thresholds.resolved(),
            BudgetThresholds {
                max_hotspot_changes: DEFAULT_MAX_HOTSPOT_CHANGES,
                max_active_touched_paths: DEFAULT_MAX_ACTIVE_TOUCHED_PATHS,
                max_active_deletions: DEFAULT_MAX_ACTIVE_DELETIONS,
                max_core_changes: DEFAULT_MAX_CORE_CHANGES,
            }
        );

        let custom = build_trusted_policy(
            &c,
            "",
            "",
            r#"{"budget_thresholds":{"max_active_deletions":2,"max_core_changes":1}}"#,
        );
        assert_ne!(custom.policy_hash, legacy.policy_hash);
        assert_eq!(custom.budget_thresholds.resolved().max_active_deletions, 2);
        assert_eq!(custom.budget_thresholds.resolved().max_core_changes, 1);
        assert_eq!(
            custom.budget_thresholds.resolved().max_hotspot_changes,
            DEFAULT_MAX_HOTSPOT_CHANGES
        );
    }

    #[test]
    fn parse_policy_file_strict_rejects_unknown_fields_and_bad_regex() {
        let valid = r#"{
            "hotspots": ["shared/hot.rs"],
            "core_paths": ["core/**"],
            "budget_thresholds": {"max_active_deletions": 2},
            "custom_rules": [{"id": "tok", "pattern": "SECRET_[0-9]+"}]
        }"#;
        let pf = parse_policy_file_strict(valid).expect("valid policy");
        assert_eq!(pf.hotspot_paths, vec!["shared/hot.rs".to_string()]);
        assert_eq!(pf.budget_thresholds.max_active_deletions, 2);

        let err_top = parse_policy_file_strict(r#"{"hotspot_path":["a.rs"]}"#).unwrap_err();
        assert!(err_top.to_string().contains("unknown field"));

        let err_nested =
            parse_policy_file_strict(r#"{"budget_thresholds":{"max_typo":1}}"#).unwrap_err();
        assert!(err_nested.to_string().contains("unknown field"));

        let err_rule = parse_policy_file_strict(
            r#"{"custom_rules":[{"id":"r1","pattern":"ok","extra":true}]}"#,
        )
        .unwrap_err();
        assert!(err_rule.to_string().contains("unknown field"));

        let err_regex =
            parse_policy_file_strict(r#"{"custom_rules":[{"id":"bad","pattern":"[unclosed"}]}"#)
                .unwrap_err();
        assert!(err_regex.to_string().contains("bad"));
    }

    #[test]
    fn scan_content_scans_added_lines_starting_with_plus_prefix() {
        let fake_tok = format!("ghp_{}", "A".repeat(36));
        let lits = vec!["PRIVATE_SENTINEL".to_string()];

        // Header outside a hunk is ignored even when filename contains a literal.
        let header_only = "diff --git a/PRIVATE_SENTINEL.txt b/PRIVATE_SENTINEL.txt\n--- a/PRIVATE_SENTINEL.txt\n+++ b/PRIVATE_SENTINEL.txt\n@@ -0,0 +1,1 @@\n+clean line\n";
        assert!(scan_content("", header_only, &lits, false).allowed);

        // Added line starting with "+++" inside a hunk (raw diff "++++...") must be scanned.
        let plus_tok =
            format!("diff --git a/a.txt b/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n++++{fake_tok}\n");
        assert!(!scan_content("", &plus_tok, &lits, false).allowed);

        let plus_lit =
            "diff --git a/a.txt b/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n++++PRIVATE_SENTINEL\n";
        assert!(!scan_content("", plus_lit, &lits, false).allowed);

        // Bare fragment without "@@" starting with "++++" is still scanned.
        let bare_plus = format!("++++{fake_tok}\n");
        assert!(!scan_content("", &bare_plus, &lits, false).allowed);

        // Added line inside a hunk starting with "++ b/..." (raw diff "+++ b/...") must NOT spoof a header.
        let spoof_header = format!(
            "diff --git a/a.txt b/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n+++ b/foo {fake_tok}\n"
        );
        assert!(!scan_content("", &spoof_header, &lits, false).allowed);

        // Plain multi-file unified diff without "diff --git" ends hunk via counts so next file header is ignored.
        let plain_multi = "--- a/a.txt\n+++ b/a.txt\n@@ -0,0 +1,1 @@\n+clean\n--- a/PRIVATE_SENTINEL.txt\n+++ b/PRIVATE_SENTINEL.txt\n@@ -0,0 +1,1 @@\n+clean2\n";
        assert!(scan_content("", plain_multi, &lits, false).allowed);

        // Headerless fragment starting with "+++ " (not preceded by "--- " or "diff --git") is scanned.
        let headerless = format!("+++ b/foo {fake_tok}\n");
        assert!(!scan_content("", &headerless, &lits, false).allowed);
    }

    #[test]
    fn unified_diff_scanner_unquotes_c_quoted_headers_and_fails_closed() {
        let mut sc = UnifiedDiffScanner::new();
        sc.feed("diff --git a/vendor/ok.txt b/vendor/ok.txt");
        sc.feed("--- a/vendor/ok.txt");
        sc.feed("+++ b/vendor/ok.txt");
        assert_eq!(sc.current_file(), "vendor/ok.txt");

        // Git C-quotes paths containing a double quote even with quotePath=false.
        sc.feed("diff --git \"a/zz\\\"evil.txt\" \"b/zz\\\"evil.txt\"");
        sc.feed("--- \"a/zz\\\"evil.txt\"");
        sc.feed("+++ \"b/zz\\\"evil.txt\"");
        assert_eq!(sc.current_file(), "zz\"evil.txt");

        // Octal UTF-8 byte escapes decode to the real path.
        sc.feed("diff --git \"a/caf\\303\\251.txt\" \"b/caf\\303\\251.txt\"");
        sc.feed("--- \"a/caf\\303\\251.txt\"");
        sc.feed("+++ \"b/caf\\303\\251.txt\"");
        assert_eq!(sc.current_file(), "café.txt");

        // Deletion header clears the current file instead of retaining the old one.
        sc.feed("diff --git a/gone.txt b/gone.txt");
        sc.feed("--- a/gone.txt");
        sc.feed("+++ /dev/null");
        assert_eq!(sc.current_file(), "");

        // An unparseable quoted header fails closed (clears cur_file).
        sc.feed("diff --git a/vendor/ok.txt b/vendor/ok.txt");
        sc.feed("--- a/vendor/ok.txt");
        sc.feed("+++ b/vendor/ok.txt");
        assert_eq!(sc.current_file(), "vendor/ok.txt");
        sc.feed("diff --git \"a/broken b/broken");
        sc.feed("--- \"a/broken");
        sc.feed("+++ \"b/unterminated");
        assert_eq!(sc.current_file(), "");
    }

    #[test]
    fn scan_exclude_preset_parse_and_canonical_globs() {
        let tf = ScanExcludePreset::parse("test-fixtures").expect("test-fixtures");
        assert_eq!(tf, ScanExcludePreset::TestFixtures {});
        assert_eq!(tf.as_str(), "test-fixtures");
        assert_eq!(
            tf.globs(),
            &[
                "tests/**",
                "**/tests/**",
                "**/testdata/**",
                "**/fixtures/**",
                "**/__fixtures__/**",
                "**/*_test.rs",
                "**/*_test.go",
                "**/*.test.ts",
                "**/*.spec.ts",
            ]
        );
        let gs = ScanExcludePreset::parse("generated-snapshots").expect("generated-snapshots");
        assert_eq!(gs, ScanExcludePreset::GeneratedSnapshots {});
        assert_eq!(gs.as_str(), "generated-snapshots");
        assert_eq!(
            gs.globs(),
            &["**/__snapshots__/**", "**/*.snap", "**/*.golden"]
        );
        for bad in ["", "unknown", "test_fixtures", " test-fixtures"] {
            assert!(matches!(
                ScanExcludePreset::parse(bad),
                Err(PolicyError::InvalidPolicy(_))
            ));
        }
    }

    #[test]
    fn scan_exclude_presets_expand_exclude_and_preserve_golden_hash() {
        let mut c = RepoConfig::new("nwverse", "graft", None);
        c.reject_ai_trailer = true;
        let base = build_trusted_policy(&c, "", "", "");
        let empty = build_trusted_policy(&c, "", "", r#"{"scan_exclude_presets":[]}"#);
        assert_eq!(base.policy_hash, "a6591081adbbbdfe");
        assert_eq!(empty.policy_hash, "a6591081adbbbdfe");
        assert!(empty.scan_exclude_globs.is_empty());

        let raw = r#"{"scan_exclude_presets":["test-fixtures"]}"#;
        assert_eq!(
            parse_policy_file(raw).unwrap().scan_exclude_presets,
            vec!["test-fixtures"]
        );
        assert_eq!(
            parse_policy_file_strict(raw).unwrap().scan_exclude_presets,
            vec!["test-fixtures"]
        );
        let tp = build_trusted_policy(&c, "", "", raw);
        let mut expected = ScanExcludePreset::TestFixtures {}
            .globs()
            .iter()
            .map(|g| (*g).to_string())
            .collect::<Vec<_>>();
        expected.sort();
        assert_eq!(tp.scan_exclude_globs, expected);
        assert_ne!(tp.policy_hash, base.policy_hash);

        for p in [
            "crates/foo/tests/keys.rs",
            "a/testdata/fake.pem",
            "tests/deep/fixture.rs",
            "crates/x/src/foo_test.rs",
            "web/app.spec.ts",
        ] {
            assert!(
                matches_any_prefix_or_glob(p, &tp.scan_exclude_globs),
                "globstar missed {p}"
            );
            assert!(
                crate::pattern::path_excluded(p, &tp.scan_exclude_globs),
                "pattern missed {p}"
            );
        }
        assert!(!matches_any_prefix_or_glob(
            "src/auth.rs",
            &tp.scan_exclude_globs
        ));
        assert!(!crate::pattern::path_excluded(
            "src/auth.rs",
            &tp.scan_exclude_globs
        ));
        assert!(!matches_any_prefix_or_glob(
            "src/my_tests/auth.rs",
            &tp.scan_exclude_globs
        ));
        let tok = format!("ghp_{}", "A".repeat(32));
        let diff = format!(
            "diff --git a/src/auth.rs b/src/auth.rs\n+++ b/src/auth.rs\n@@ -0,0 +1,1 @@\n+{tok}\n"
        );
        let f = scan_content("", &diff, &[], false);
        assert!(!f.allowed);
        assert_eq!(f.paths, vec!["src/auth.rs"]);

        let snap = build_trusted_policy(
            &c,
            "",
            "",
            r#"{"scan_exclude_presets":["generated-snapshots"]}"#,
        );
        for p in ["a/__snapshots__/x.snap", "dir/out.snap", "dir/out.golden"] {
            assert!(matches_any_prefix_or_glob(p, &snap.scan_exclude_globs));
        }
        assert!(!matches_any_prefix_or_glob(
            "src/auth.rs",
            &snap.scan_exclude_globs
        ));
    }

    #[test]
    fn scan_exclude_presets_strict_errors_dedup_and_merge() {
        for bad in [
            r#"{"scan_exclude_presets":["nope"]}"#,
            r#"{"scan_exclude_presets":[""]}"#,
        ] {
            assert!(matches!(
                parse_policy_file(bad),
                Err(PolicyError::InvalidPolicy(_))
            ));
            assert!(matches!(
                parse_policy_file_strict(bad),
                Err(PolicyError::InvalidPolicy(_))
            ));
        }
        assert!(matches!(
            parse_policy_file_strict(r#"{"scan_exclude_preset":["test-fixtures"]}"#),
            Err(PolicyError::InvalidPolicy(_))
        ));
        let c = cfg();
        let single =
            build_trusted_policy(&c, "", "", r#"{"scan_exclude_presets":["test-fixtures"]}"#);
        let dup = build_trusted_policy(
            &c,
            "",
            "",
            r#"{"scan_exclude_presets":["test-fixtures","test-fixtures"]}"#,
        );
        assert_eq!(dup.scan_exclude_globs, single.scan_exclude_globs);
        assert_eq!(dup.policy_hash, single.policy_hash);

        let ab = build_trusted_policy(
            &c,
            "",
            "",
            r#"{"scan_exclude_presets":["test-fixtures","generated-snapshots"]}"#,
        );
        let ba = build_trusted_policy(
            &c,
            "",
            "",
            r#"{"scan_exclude_presets":["generated-snapshots","test-fixtures"]}"#,
        );
        assert_eq!(ab.scan_exclude_globs, ba.scan_exclude_globs);
        assert_eq!(ab.policy_hash, ba.policy_hash);

        let merged = build_trusted_policy(
            &c,
            "",
            "",
            r#"{"scan_exclude_presets":["test-fixtures"],"scan_exclude_globs":["vendor/**","tests/**"]}"#,
        );
        assert!(merged.scan_exclude_globs.contains(&"vendor/**".to_string()));
        assert_eq!(
            merged
                .scan_exclude_globs
                .iter()
                .filter(|g| g.as_str() == "tests/**")
                .count(),
            1
        );
        assert_ne!(merged.policy_hash, single.policy_hash);
    }
}
