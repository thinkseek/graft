//! Control Plane orchestration: repo lifecycle, exact-head evaluation, radar,
//! speculative train, landing, shadow sync, hooks and background loops.
//!
//! Rust port of `internal/controlplane/controlplane.go`. Every Git/ODB/CAS
//! operation goes through [`graft_core::traits::DataPlaneClient`]; this crate
//! never depends on `graft-dp` and never spawns `git`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use graft_core::model::{
    Attestation, AttestationVerdictKind, AuthMode, BudgetAlertKind, BudgetThresholdAlert, Change,
    ChangeStateKind, DaemonMetrics, DanglingDeletionAlert, DanglingReferenceReason, DataPlaneNode,
    DataPlaneNodeStatus, HotspotContention, Mergeability, MergeabilityKind, OverlapConflict,
    OverlapPair, PeerRelation, PeerStatus, PeerSyncState, Principal, PrincipalKind,
    ProtectedApproval, RadarReport, RepoConfig, RepoMetrics, Role, RuntimeMetrics, ShadowSnapshot,
    ShadowStatus, StagedPeerSummary, Timestamp, TokenRecord, TrainEntry, TrainEntryStatus,
    TrainExecutionReport, TrainReport, uses_upstream_shorthand, valid_segment,
};
use graft_core::policy::{
    TrustedPolicy, analyze_blast, build_trusted_policy, classify_conflicts, compile_custom_rules,
    evaluate_path_policy, is_mechanical_only, parse_policy_file_strict,
};
use graft_core::push_rbac_verified::{
    GraftPushRbacChangeIdClass, GraftPushRbacGraftRole, GraftPushRbacRefUpdateVerdict,
    graft_push_rbac_decide_ref_update, graft_push_rbac_is_change_id_reserved_for_hook,
    graft_push_rbac_role_at_least,
};
use graft_core::reconcile_gates_verified::{
    GraftReconcileGatesAttestationDecision, GraftReconcileGatesBatchExecuteVerdict,
    GraftReconcileGatesDriftClass, GraftReconcileGatesFailureBucket,
    GraftReconcileGatesPeerHealAction, GraftReconcileGatesPeerRel,
    GraftReconcileGatesReconcileAction, GraftReconcileGatesRepoMode,
    GraftReconcileGatesSagaOutcome, graft_reconcile_gates_decide_attestation_gate,
    graft_reconcile_gates_decide_batch_execute, graft_reconcile_gates_decide_batch_saga_rollback,
    graft_reconcile_gates_decide_main_drift, graft_reconcile_gates_decide_peer_reconcile,
    graft_reconcile_gates_decide_peer_self_heal,
};
use graft_core::text::short_oid;
use graft_core::traits::{ControlPlaneClient, DataPlaneClient, RpcError};
use graft_core::wire::{
    AuthorizeGitRequest, AuthorizeGitResponse, BatchMergeTreeRequest, BatchReadBlobsRequest,
    BlobRef, ChainMergeTreeRequest, ChainMergeTreeStep, CommitInfoRequest, CommitTreeRequest,
    DiffMode, DiffRequest, DiffResponse, EnsureRepoRequest, HookRefResult, HookRequest,
    HookResponse, LandRequest, MaintainRequest, MergeTreeJob, MergeTreeResult, PeerProbeRequest,
    ReadBlobRequest, Ref, RepoKey, ResolveRefRequest, ScanRequest, ScanTreeRequest,
    ShadowFetchRequest, TreeScanReport, TreeScanRequest, TreeScanScope, UpdateRefRequest,
    UpstreamPushPolicy, UpstreamPushRequest, lease_id_from_push_options, strict_lease_enabled,
};

use crate::auth::{
    DEV_OPEN_ROLE, HttpAuth, TokenRegistry, hash_token, repo_scope_allows, try_generate_raw_token,
};
use crate::error::{CpError, CpResult};
use crate::github::{self, GithubPR, RawHttpResponse};
use crate::nodes::NodeRegistry;
use crate::store::Store;
use crate::timex;

const ZERO_OID: &str = "0000000000000000000000000000000000000000";

fn parallel_map_opt<T: Sync, R: Send>(
    items: &[T],
    max_workers: usize,
    f: impl Fn(&T) -> Option<R> + Sync,
) -> Vec<Option<R>> {
    if items.len() <= 1 {
        return items.iter().map(f).collect();
    }
    let workers = items.len().min(max_workers.max(1));
    let next = AtomicUsize::new(0);
    let mut out: Vec<Option<R>> = (0..items.len()).map(|_| None).collect();
    std::thread::scope(|scope| {
        let handles: Vec<_> = (0..workers)
            .map(|_| {
                scope.spawn(|| {
                    let mut local = Vec::new();
                    loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= items.len() {
                            break;
                        }
                        local.push((i, f(&items[i])));
                    }
                    local
                })
            })
            .collect();
        for h in handles {
            if let Ok(results) = h.join() {
                for (i, res) in results {
                    out[i] = res;
                }
            }
        }
    });
    out
}

fn change_target_branch<'a>(c: &'a Change, cfg: &'a RepoConfig) -> &'a str {
    if c.target_branch.is_empty() {
        &cfg.default_branch
    } else {
        &c.target_branch
    }
}

fn cp_error_to_rpc(err: CpError) -> RpcError {
    match err {
        CpError::Rpc(rpc) => rpc,
        other => RpcError::Internal(other.to_string()),
    }
}

/// Extract the DP watermark from a `StaleEpoch` message such as
/// `got 4 < current 9 for owner/repo`.
fn parse_stale_epoch_current(msg: &str) -> Option<u64> {
    let idx = msg.find("current ")?;
    let rest = &msg[idx + "current ".len()..];
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// Options for one shadow synchronization pass.
#[derive(Debug, Clone)]
pub struct ShadowSyncOptions {
    pub shallow_depth: i64,
    pub max_prs: i64,
    pub fetch_all_kept: FetchAllKept,
    pub github_api: GitHubApiMode,
    pub github_repo: String,
}

/// Closed toggle for `fetch_all_kept` (avoids a two-bool Cartesian struct).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchAllKept {
    On,
    Off,
}

/// Closed toggle for the GitHub REST API (`skip_github_api` inverted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitHubApiMode {
    Enabled,
    Disabled,
}

/// Opt-in background peer auto-heal policy (closed Sum; never a bool).
///
/// Default is [`PeerAutoHealPolicy::Disabled {}`] so diverged peers stay
/// fail-closed unless the operator explicitly opts in via
/// `GRAFT_PEER_AUTO_HEAL`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAutoHealPolicy {
    Disabled {},
    Enabled {},
}

/// Parse the opt-in toggle: `1`/`true`/`yes`/`on` (ASCII case-insensitive)
/// enable auto-heal; unset, empty, or any other value fail closed.
#[must_use]
pub fn parse_peer_auto_heal_policy(raw: Option<&str>) -> PeerAutoHealPolicy {
    let raw = raw.unwrap_or("").trim();
    if raw.eq_ignore_ascii_case("1")
        || raw.eq_ignore_ascii_case("true")
        || raw.eq_ignore_ascii_case("yes")
        || raw.eq_ignore_ascii_case("on")
    {
        PeerAutoHealPolicy::Enabled {}
    } else {
        PeerAutoHealPolicy::Disabled {}
    }
}

/// Read [`PeerAutoHealPolicy`] from `GRAFT_PEER_AUTO_HEAL`.
#[must_use]
pub fn peer_auto_heal_policy_from_env() -> PeerAutoHealPolicy {
    let raw = std::env::var("GRAFT_PEER_AUTO_HEAL").ok();
    parse_peer_auto_heal_policy(raw.as_deref())
}

/// Closed outcome of evaluating and healing a diverged peer tip.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PeerHealOutcome {
    HealedSynced {},
    ConflictManualRequired { conflict_paths: Vec<String> },
}

/// Result of lossless peer divergence self-healing (`POST .../peer/heal`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PeerHealReport {
    pub repo: String,
    pub change_number: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub merged_commit_oid: String,
    pub outcome: PeerHealOutcome,
    pub peer_status: PeerStatus,
}

/// Per-repository merge-train and peer-reconcile readiness row.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FleetRepoTrainRow {
    pub repo: String,
    pub mode: String,
    pub default_branch: String,
    pub base_oid: String,
    pub open_changes: usize,
    pub clean_count: usize,
    pub blocked_count: usize,
    pub active_leases: usize,
    pub peer_state: String,
    pub peer_consecutive_failures: u32,
}

/// Aggregated merge-train and peer readiness across a fleet or organization.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FleetTrainSummary {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org: Option<String>,
    pub total_repos: usize,
    pub repos_with_open_changes: usize,
    pub total_open_changes: usize,
    pub total_clean: usize,
    pub total_blocked: usize,
    pub unhealthy_peers: usize,
    pub diverged_peers: usize,
    pub repos: Vec<FleetRepoTrainRow>,
}

impl Default for ShadowSyncOptions {
    fn default() -> Self {
        Self {
            shallow_depth: 0,
            max_prs: 0,
            fetch_all_kept: FetchAllKept::Off,
            github_api: GitHubApiMode::Enabled,
            github_repo: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
struct CachedGithubPrs {
    etag: String,
    limit: i64,
    prs: Vec<GithubPR>,
}

/// Immutable cache key for [`TrustedPolicy`] pinned to `(repo, base_oid)` and
/// a SHA-256 fingerprint of all policy-relevant [`RepoConfig`] fields.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PolicyCacheKey {
    repo: String,
    base_oid: String,
    config_digest: [u8; 32],
}

fn policy_config_digest(cfg: &RepoConfig) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    let mut h = Sha256::new();
    let feed = |h: &mut Sha256, s: &str| {
        h.update((s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    let feed_slice = |h: &mut Sha256, xs: &[String]| {
        h.update((xs.len() as u64).to_le_bytes());
        for s in xs {
            feed(h, s);
        }
    };
    feed(&mut h, &cfg.default_branch);
    feed_slice(&mut h, &cfg.hotspot_paths);
    feed_slice(&mut h, &cfg.protected_paths);
    feed_slice(&mut h, &cfg.privacy_literals);
    feed_slice(&mut h, &cfg.required_checks);
    h.update((cfg.custom_rules.len() as u64).to_le_bytes());
    for r in &cfg.custom_rules {
        feed(&mut h, &r.id);
        feed(&mut h, &r.pattern);
        feed(&mut h, &r.description);
    }
    h.update(cfg.max_blob_bytes.to_le_bytes());
    h.update(cfg.max_scan_bytes.to_le_bytes());
    feed_slice(&mut h, &cfg.scan_exclude_globs);
    h.update([u8::from(cfg.reject_ai_trailer)]);
    h.finalize().into()
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrainPlanCacheKey {
    repo: String,
    base_oid: String,
    policy_hash: String,
    max_batch: usize,
    previous_base_oid: String,
    input_fingerprint: [u8; 32],
}

const TRAIN_PLAN_CACHE_MAX_ENTRIES: usize = 128;
const WEBHOOK_DELIVERY_DEDUP_MAX: usize = 1_024;

struct TrainBatchSnapshot<'a> {
    cfg: &'a RepoConfig,
    base_oid: &'a str,
    tp: &'a TrustedPolicy,
    shared_mb: Option<&'a HashMap<i64, String>>,
}

/// Shared live runtime counters & gauges updated by the HTTP server and read
/// by [`ControlPlane::daemon_metrics`].
#[derive(Debug, Default)]
pub struct RuntimeTelemetry {
    pub overflow_active: Arc<AtomicUsize>,
    pub sse_active: Arc<AtomicUsize>,
    pub http_auth_denied: AtomicU64,
    pub http_5xx: AtomicU64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RadarCacheChange {
    number: i64,
    head_oid: String,
    state: ChangeStateKind,
    title: String,
    target_branch: String,
    touched_paths: usize,
    deleted_paths: usize,
    core_paths: usize,
}

/// Cache key for [`RadarReport`] pinned to base, policy hash, and active
/// change head/title/target/path fingerprints.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RadarCacheKey {
    base_oid: String,
    policy_hash: String,
    changes: Vec<RadarCacheChange>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TrainCacheChange {
    number: i64,
    head_oid: String,
    state: ChangeStateKind,
    draft: bool,
    evicted_head_oid: String,
    title: String,
    target_branch: String,
}

/// Cache key for [`TrainReport`] pinned to base, policy hash, and active
/// change ordering / head / title / target / draft / eviction state.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TrainCacheKey {
    base_oid: String,
    policy_hash: String,
    changes: Vec<TrainCacheChange>,
}

struct Candidate {
    idx_a: usize,
    idx_b: usize,
    pair: OverlapPair,
}

enum TrainSlotPreview {
    Clean { mr: MergeTreeResult },
    Blocked { entry: TrainEntry },
}

/// Request payload for `PATCH /api/v1/repos/{owner}/{repo}/git/refs/{ref}` (#19).
#[derive(Debug, Clone)]
pub struct GitRefUpdate {
    pub ref_name: String,
    pub new_oid: String,
    pub expected_old_oid: String,
    pub force: bool,
}

/// Normalize and strictly validate a Git Data API ref path (`heads/foo` or
/// `refs/heads/foo`, `tags/v1` or `refs/tags/v1`). Rejects hidden/internal
/// namespaces (`refs/graft/*`, `refs/pull/*`, `refs/changes/*`) and unsafe
/// Git ref syntax (#19).
pub fn normalize_public_git_ref(raw: &str) -> CpResult<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    let full = if trimmed.starts_with("refs/") {
        trimmed.to_string()
    } else if trimmed.starts_with("heads/") || trimmed.starts_with("tags/") {
        format!("refs/{trimmed}")
    } else {
        return Err(CpError::Forbidden(format!(
            "ref {raw:?} must target refs/heads/* or refs/tags/*"
        )));
    };
    let rest = full
        .strip_prefix("refs/heads/")
        .or_else(|| full.strip_prefix("refs/tags/"))
        .ok_or_else(|| {
            CpError::Forbidden(format!(
                "ref {full:?} must target refs/heads/* or refs/tags/*"
            ))
        })?;
    if rest.is_empty()
        || rest.ends_with('/')
        || rest.ends_with('.')
        || rest.ends_with(".lock")
        || rest.contains("..")
        || rest.contains("//")
        || rest.contains("@{")
        || rest.contains('\\')
        || rest
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'['))
        || rest
            .split('/')
            .any(|seg| seg.is_empty() || seg.starts_with('.') || seg.ends_with(".lock"))
    {
        return Err(CpError::invalid(format!("invalid git ref name: {full:?}")));
    }
    Ok(full)
}

fn is_valid_hex_oid(oid: &str) -> bool {
    oid.len() == 40 && oid.bytes().all(|b| b.is_ascii_hexdigit())
}

fn push_rbac_role(role: Role) -> GraftPushRbacGraftRole {
    match role {
        Role::Read => GraftPushRbacGraftRole::Read,
        Role::Write => GraftPushRbacGraftRole::Write,
        Role::Maintainer => GraftPushRbacGraftRole::Maintainer,
        Role::Admin => GraftPushRbacGraftRole::Admin,
    }
}

fn role_at_least(caller: Role, required: Role) -> bool {
    graft_push_rbac_role_at_least(push_rbac_role(caller), push_rbac_role(required))
}

fn ensure_git_ref_writable(
    cfg: &RepoConfig,
    full_ref: &str,
    caller_role: Role,
    is_delete: bool,
    force: bool,
) -> CpResult<()> {
    if cfg.mode == graft_core::model::RepoModeKind::ShadowReadOnly {
        return Err(CpError::Forbidden(
            "repository is shadow_read_only; ref writes are disabled".to_string(),
        ));
    }
    if cfg
        .hide_ref_prefixes
        .iter()
        .any(|p| !p.is_empty() && full_ref.starts_with(p))
    {
        return Err(CpError::Forbidden(format!(
            "ref {full_ref:?} is under a hidden/protected prefix"
        )));
    }
    let default_ref = format!("refs/heads/{}", cfg.default_branch);
    let is_default_ref = full_ref == default_ref;
    if is_default_ref && is_delete {
        return Err(CpError::Forbidden(format!(
            "cannot delete default branch {default_ref:?} via Git Data API"
        )));
    }
    // Git Data API policy keeps non-default branch deletion available to
    // writers; protected default deletion was rejected above.
    let verdict = graft_push_rbac_decide_ref_update(
        push_rbac_role(caller_role),
        is_default_ref,
        false,
        force,
    );
    match verdict {
        GraftPushRbacRefUpdateVerdict::Allow => Ok(()),
        GraftPushRbacRefUpdateVerdict::DenyProtectedDefaultOrForce => Err(CpError::Forbidden(
            "updating default branch or force-updating a ref requires maintainer role".to_string(),
        )),
        GraftPushRbacRefUpdateVerdict::DenyDeleteRequiresMaintainer => Err(CpError::Forbidden(
            format!("deleting ref {full_ref:?} requires maintainer role"),
        )),
        GraftPushRbacRefUpdateVerdict::DenyInsufficientRole => {
            if is_default_ref || force {
                Err(CpError::Forbidden(
                    "updating default branch or force-updating a ref requires maintainer role"
                        .to_string(),
                ))
            } else {
                Err(CpError::Forbidden(format!(
                    "role {} insufficient to update ref {full_ref:?}",
                    caller_role.as_str()
                )))
            }
        }
    }
}

/// Fields binding a one-time protected-path approval to one exact push update.
#[derive(Debug, Clone)]
pub struct ApprovalSpec<'a> {
    pub ref_name: &'a str,
    pub head_oid: &'a str,
    pub ttl_secs: i64,
    pub reason: &'a str,
}

/// Bounded concurrency semaphore for heavy Git-spawning computations (e.g.
/// cold `/train` or `/radar` across many distinct repositories simultaneously).
struct ConcurrencyGate {
    limit: usize,
    active: Mutex<usize>,
    cv: Condvar,
}

struct GatePermit<'a> {
    gate: &'a ConcurrencyGate,
}

impl Drop for GatePermit<'_> {
    fn drop(&mut self) {
        let mut active = self.gate.active.lock().expect("gate lock poisoned");
        *active = active.saturating_sub(1);
        self.gate.cv.notify_one();
    }
}

impl ConcurrencyGate {
    fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            active: Mutex::new(0),
            cv: Condvar::new(),
        }
    }

    fn acquire(&self) -> GatePermit<'_> {
        let mut active = self.active.lock().expect("gate lock poisoned");
        while *active >= self.limit {
            active = self.cv.wait(active).expect("gate cv poisoned");
        }
        *active += 1;
        GatePermit { gate: self }
    }

    fn acquire_timeout(&self, timeout: Duration) -> Option<GatePermit<'_>> {
        let deadline = Instant::now() + timeout;
        let mut active = self.active.lock().expect("gate lock poisoned");
        while *active >= self.limit {
            let rem = deadline.checked_duration_since(Instant::now())?;
            let (guard, res) = self.cv.wait_timeout(active, rem).expect("gate cv poisoned");
            active = guard;
            if res.timed_out() && *active >= self.limit {
                return None;
            }
        }
        *active += 1;
        Some(GatePermit { gate: self })
    }
}

const MAX_CONCURRENT_ANALYSIS: usize = 8;
const MAX_CONCURRENT_SCANS: usize = 16;
const SCAN_GATE_WAIT: Duration = Duration::from_secs(10);
/// Cap per-pair `shared_paths` retained in [`RadarReport`] so even two
/// legitimate multi-thousand-file PRs cannot inflate `radar_cache` O(N² × M).
const MAX_RADAR_SHARED_PATHS: usize = 256;

/// The Control Plane. Coordination truth lives in [`Store`]; all Git work is
/// delegated to the injected [`DataPlaneClient`].
pub struct ControlPlane {
    pub store: Arc<Store>,
    pub dp: Arc<dyn DataPlaneClient>,
    /// Multi-Data-Plane node registry (#17).
    pub nodes: Arc<NodeRegistry>,
    pub internal_token: String,
    pub role: String,
    /// Optional override for the GitHub API base (local fake servers). Empty
    /// means `gh api` when available, else `https://api.github.com`.
    pub github_api_base: String,
    /// AuthN/AuthZ mode. The CLI defaults to [`AuthMode::Strict`]; the
    /// library constructor defaults to [`AuthMode::DevOpen`] for embedded
    /// backward compatibility.
    pub auth_mode: AuthMode,
    /// Optional plain-HTTP base URL of the co-located/remote Data Plane for
    /// transparent reverse-proxying of Git smart-HTTP paths (e.g.
    /// `http://127.0.0.1:9000`). Empty in all-in-one/embedded use, where the
    /// HTTP server's in-process fallback handles Git paths directly. The CP
    /// never links `graft-dp` and never spawns git; this is only a TCP forward.
    pub dp_http_base: String,
    /// When true, honor `X-Forwarded-Proto` / `X-Forwarded-Host` from a trusted
    /// reverse proxy when constructing absolute canonical URLs. Defaults to
    /// false (direct clients only; forwarded headers are ignored).
    pub trust_proxy: bool,
    /// Token registry (records hold only SHA-256 digests).
    pub tokens: Arc<TokenRegistry>,
    pr_cache: Mutex<HashMap<String, CachedGithubPrs>>,
    policy_cache: Mutex<PolicyCache>,
    radar_cache: RwLock<HashMap<String, (RadarCacheKey, Arc<RadarReport>)>>,
    train_cache: RwLock<HashMap<String, (TrainCacheKey, Arc<TrainReport>)>>,
    train_plan_cache: RwLock<HashMap<TrainPlanCacheKey, Arc<graft_core::model::TrainBatchPlan>>>,
    webhook_deliveries: Mutex<(std::collections::VecDeque<String>, HashSet<String>)>,
    /// Per-repo singleflight locks preventing cold-cache stampedes on `/radar`
    /// and `/train` under high-concurrency reads.
    radar_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    train_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Global bound on simultaneous cross-repo radar/train Git recomputations.
    analysis_gate: ConcurrencyGate,
    /// Dedicated non-blocking concurrency cap for `/scan` so scans never starve `/train` or `/radar`.
    scan_gate: ConcurrencyGate,
    /// Exact per-repository lock map for shadow sync / peer push / maintenance.
    /// Keyed only by validated `owner/name` coordinates so distinct repos never
    /// collide on a shared stripe.
    ///
    /// LOCK HIERARCHY (strict; never acquire in reverse order):
    /// `shadow_lock -> mutation_lock -> epoch_lock -> store persist lock`.
    shadow_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Exact per-repository lock map serializing (epoch assignment + DP apply)
    /// so monotonic fencing epochs reach the DP in order even under concurrent
    /// pushes (#44).
    epoch_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Exact per-repository landing/mutation lock serializing train execution
    /// and materialization against concurrent create/update/close/head-update
    /// mutations. Always acquired before `shadow_locks` (see hierarchy above).
    mutation_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    /// Separate striped table for attacker-controlled spawn-bundle task ids;
    /// isolated from repo shadow/peer-push locks so task slugs cannot cause
    /// cross-repo lock contention.
    spawn_bundle_locks: Vec<Arc<Mutex<()>>>,
    /// Durable async peer-reconcile wake channel. The counter increments on
    /// every local land/train advance for a Primary+upstream repo; the unified
    /// background loop waits on the condvar for sub-second convergence.
    peer_wake: Arc<(Mutex<u64>, Condvar)>,
    /// Process construction instant used for `DaemonMetrics.uptime_secs`.
    started_at: Instant,
    /// Shared live HTTP/SSE runtime gauges & error counters.
    pub telemetry: RuntimeTelemetry,
}

/// Maximum cached `(repo, base_oid, policy_config)` entries held in RAM;
/// overflows evict only the single least-recently-used entry.
const POLICY_CACHE_MAX_ENTRIES: usize = 1_024;

#[derive(Default)]
struct PolicyCache {
    entries: HashMap<PolicyCacheKey, (u64, Arc<TrustedPolicy>, bool)>,
    tick: u64,
}

impl PolicyCache {
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.len()
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn get(&mut self, key: &PolicyCacheKey) -> Option<(Arc<TrustedPolicy>, bool)> {
        let entry = self.entries.get_mut(key)?;
        self.tick = self.tick.wrapping_add(1);
        entry.0 = self.tick;
        Some((Arc::clone(&entry.1), entry.2))
    }

    fn insert(&mut self, key: PolicyCacheKey, value: Arc<TrustedPolicy>, strict_ok: bool) {
        self.tick = self.tick.wrapping_add(1);
        if let Some(entry) = self.entries.get_mut(&key) {
            entry.0 = self.tick;
            entry.1 = value;
            entry.2 |= strict_ok;
            return;
        }
        if self.entries.len() >= POLICY_CACHE_MAX_ENTRIES
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (last_used, _, _))| *last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(key, (self.tick, value, strict_ok));
    }

    fn remove_repo(&mut self, repo: &str) {
        self.entries.retain(|k, _| k.repo != repo);
    }
}

/// Fixed number of lock stripes for spawn-bundle task locks; per-key locks
/// are hashed into this many buckets so distinct task ids can never grow
/// lock-table memory. Repo shadow/peer-push and epoch locks use exact
/// per-repo entries instead of sharing these stripes.
const LOCK_STRIPES: usize = 1024;

fn new_striped_locks() -> Vec<Arc<Mutex<()>>> {
    (0..LOCK_STRIPES)
        .map(|_| Arc::new(Mutex::new(())))
        .collect()
}

fn striped_lock(stripes: &[Arc<Mutex<()>>], key: &str) -> Arc<Mutex<()>> {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let idx = (hash as usize) % stripes.len().max(1);
    Arc::clone(&stripes[idx])
}

impl ControlPlane {
    /// Construct a Control Plane.
    #[must_use]
    pub fn new(
        store: Arc<Store>,
        dp: Arc<dyn DataPlaneClient>,
        internal_token: impl Into<String>,
        role: impl Into<String>,
    ) -> Self {
        Self {
            store: Arc::clone(&store),
            dp,
            nodes: Arc::new(NodeRegistry::load(store.data_dir())),
            internal_token: internal_token.into(),
            role: role.into(),
            github_api_base: String::new(),
            auth_mode: AuthMode::DevOpen {},
            tokens: Arc::new(TokenRegistry::new()),
            dp_http_base: String::new(),
            trust_proxy: false,
            pr_cache: Mutex::new(HashMap::new()),
            policy_cache: Mutex::new(PolicyCache::default()),
            radar_cache: RwLock::new(HashMap::new()),
            train_cache: RwLock::new(HashMap::new()),
            train_plan_cache: RwLock::new(HashMap::new()),
            webhook_deliveries: Mutex::new((std::collections::VecDeque::new(), HashSet::new())),
            radar_locks: Mutex::new(HashMap::new()),
            train_locks: Mutex::new(HashMap::new()),
            analysis_gate: ConcurrencyGate::new(MAX_CONCURRENT_ANALYSIS),
            scan_gate: ConcurrencyGate::new(MAX_CONCURRENT_SCANS),
            shadow_locks: Mutex::new(HashMap::new()),
            epoch_locks: Mutex::new(HashMap::new()),
            mutation_locks: Mutex::new(HashMap::new()),
            spawn_bundle_locks: new_striped_locks(),
            peer_wake: Arc::new((Mutex::new(0), Condvar::new())),
            started_at: Instant::now(),
            telemetry: RuntimeTelemetry::default(),
        }
    }

    fn per_repo_lock(table: &Mutex<HashMap<String, Arc<Mutex<()>>>>, key: &str) -> Arc<Mutex<()>> {
        let mut map = table.lock().expect("repo lock table poisoned");
        Arc::clone(
            map.entry(key.to_string())
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    /// Attach a shared node registry (builder style). The daemon wires the
    /// registry that also owns the DP client factory/cache so routing and the
    /// admin API observe one table.
    #[must_use]
    pub fn with_node_registry(mut self, nodes: Arc<NodeRegistry>) -> Self {
        self.nodes = nodes;
        self
    }

    /// Override the auth mode (builder style).
    #[must_use]
    pub fn with_auth_mode(mut self, mode: AuthMode) -> Self {
        self.auth_mode = mode;
        self
    }

    /// Enable/disable honoring `X-Forwarded-*` from a trusted reverse proxy.
    #[must_use]
    pub fn with_proxy_trust(mut self, trust: bool) -> Self {
        self.trust_proxy = trust;
        self
    }

    /// Attach a shared token registry (builder style).
    #[must_use]
    pub fn with_tokens(mut self, tokens: Arc<TokenRegistry>) -> Self {
        self.tokens = tokens;
        self
    }

    /// Authenticate an HTTP `Authorization` header according to the current
    /// mode. In dev-open without credentials the caller receives an
    /// anonymous developer identity.
    #[must_use]
    pub fn authenticate_http(&self, authorization: Option<&str>) -> HttpAuth {
        if let Some(rec) = self.tokens.authenticate_header(authorization) {
            return HttpAuth::Token(Box::new(rec));
        }
        if authorization.is_some() {
            // A credential was presented but did not verify.
            return HttpAuth::Invalid;
        }
        match self.auth_mode {
            AuthMode::Strict {} => HttpAuth::Invalid,
            AuthMode::DevOpen {} => HttpAuth::Anonymous {
                dev_role: DEV_OPEN_ROLE,
            },
        }
    }

    /// True when the registry has at least one active token (used by the
    /// dev-open approval bootstrap rule). Revoked-only token files do not
    /// count, so DevOpen recovers after the last active token is revoked.
    #[must_use]
    pub fn has_any_token(&self) -> bool {
        self.tokens.has_active()
    }

    /// Override the GitHub API base URL (builder style).
    #[must_use]
    pub fn with_github_api_base(mut self, base: impl Into<String>) -> Self {
        self.github_api_base = base.into();
        self
    }

    /// Set the Data Plane HTTP base used to transparently forward Git
    /// smart-HTTP requests in split control-plane role (#9 route parity).
    #[must_use]
    pub fn with_dp_http_base(mut self, base: impl Into<String>) -> Self {
        self.dp_http_base = base.into();
        self
    }

    /// Coordinate-checked per-repo lock accessor: invalid or nonexistent
    /// `owner/name` coordinates get a throwaway lock instead of inserting an
    /// entry, so phantom API requests can never grow lock-map memory.
    fn per_repo_lock_existing(
        &self,
        table: &Mutex<HashMap<String, Arc<Mutex<()>>>>,
        owner: &str,
        name: &str,
    ) -> Arc<Mutex<()>> {
        if valid_segment(owner) && valid_segment(name) && self.store.get_repo(owner, name).is_ok() {
            Self::per_repo_lock(table, &format!("{owner}/{name}"))
        } else {
            Arc::new(Mutex::new(()))
        }
    }

    pub(crate) fn repo_shadow_lock(&self, key: &str) -> Arc<Mutex<()>> {
        match key.split_once('/') {
            Some((owner, name)) if !name.contains('/') => {
                self.per_repo_lock_existing(&self.shadow_locks, owner, name)
            }
            _ => Arc::new(Mutex::new(())),
        }
    }

    /// Per-repo landing/mutation lock shared by train execution and
    /// API-level change close/head-update mutations.
    pub(crate) fn repo_mutation_lock(&self, owner: &str, name: &str) -> Arc<Mutex<()>> {
        self.per_repo_lock_existing(&self.mutation_locks, owner, name)
    }

    /// Per-task lock stripes for spawn-bundle ingest, isolated from repo
    /// shadow/peer-push locks.
    pub(crate) fn spawn_bundle_lock(&self, key: &str) -> Arc<Mutex<()>> {
        striped_lock(&self.spawn_bundle_locks, key)
    }

    /// Per-repo lock ordering fencing-epoch assignment with its DP apply.
    fn repo_epoch_lock(&self, key: &str) -> Arc<Mutex<()>> {
        match key.split_once('/') {
            Some((owner, name)) if !name.contains('/') => {
                self.per_repo_lock_existing(&self.epoch_locks, owner, name)
            }
            _ => Arc::new(Mutex::new(())),
        }
    }

    /// Drop per-repo lock-map entries after a repository is deleted so the
    /// maps stay bounded by the live repository set.
    fn prune_repo_locks(&self, owner: &str, name: &str) {
        let key = format!("{owner}/{name}");
        for table in [
            &self.mutation_locks,
            &self.shadow_locks,
            &self.epoch_locks,
            &self.radar_locks,
            &self.train_locks,
        ] {
            let mut map = table.lock().unwrap_or_else(|e| e.into_inner());
            map.remove(&key);
        }
        self.radar_cache
            .write()
            .expect("radar cache poisoned")
            .remove(&key);
        self.train_cache
            .write()
            .expect("train cache poisoned")
            .remove(&key);
        self.train_plan_cache
            .write()
            .expect("train plan cache poisoned")
            .retain(|k, _| k.repo != key);
        self.pr_cache
            .lock()
            .expect("pr cache poisoned")
            .remove(&key);
        self.policy_cache
            .lock()
            .expect("policy cache poisoned")
            .remove_repo(&key);
    }

    /// Execute one DP mutation under the per-repo epoch lock: assign the next
    /// monotonic fencing epoch, invoke `apply`, and on a DP `StaleEpoch`
    /// rejection advance the local watermark to the DP's reported epoch and
    /// retry once. Serializes epoch assignment with its DP apply so concurrent
    /// mutations cannot invert and trip the stale-epoch fence.
    pub(crate) fn run_fenced_epoch<T>(
        &self,
        owner: &str,
        name: &str,
        apply: impl FnMut(u64) -> Result<T, RpcError>,
    ) -> Result<T, RpcError> {
        self.run_fenced_epoch_with_id(owner, name, apply)
            .map(|(value, _)| value)
    }

    pub(crate) fn run_fenced_epoch_with_id<T>(
        &self,
        owner: &str,
        name: &str,
        mut apply: impl FnMut(u64) -> Result<T, RpcError>,
    ) -> Result<(T, u64), RpcError> {
        let lock = self.repo_epoch_lock(&format!("{owner}/{name}"));
        let _guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let epoch = self
            .store
            .next_ref_epoch(owner, name)
            .map_err(cp_error_to_rpc)?;
        match apply(epoch) {
            Ok(value) => Ok((value, epoch)),
            Err(RpcError::StaleEpoch(msg)) => {
                let Some(current) = parse_stale_epoch_current(&msg) else {
                    return Err(RpcError::StaleEpoch(msg));
                };
                let advanced = self
                    .store
                    .advance_ref_epoch(owner, name, current)
                    .and_then(|_| self.store.next_ref_epoch(owner, name))
                    .map_err(cp_error_to_rpc)?;
                let value = apply(advanced)?;
                Ok((value, advanced))
            }
            Err(e) => Err(e),
        }
    }

    // -- repos -------------------------------------------------------------

    /// Create CP state and ensure the Data Plane repository exists.
    ///
    /// Serialized under the per-repo lock hierarchy
    /// `shadow -> mutation -> epoch -> persist` so a concurrent `update_repo`
    /// or rollback cannot race the create/ensure/rollback sequence.
    pub fn create_repo(&self, cfg: RepoConfig) -> CpResult<RepoConfig> {
        // Validate/normalize before touching per-repo lock maps so malformed
        // coordinates can never insert entries for repositories that will
        // never exist.
        let mut cfg = cfg;
        cfg.normalize()
            .map_err(|e| CpError::Invalid(e.to_string()))?;
        // Multi-DP placement gate (#17): a pinned node must exist and accept
        // new repositories. Repos already on a draining/unhealthy node keep
        // serving because routing never checks status on the read path.
        if !cfg.data_plane_node_id.is_empty() {
            self.nodes.check_creatable(&cfg.data_plane_node_id)?;
        }
        let lock_key = format!("{}/{}", cfg.owner, cfg.name);
        let shadow_lock = Self::per_repo_lock(&self.shadow_locks, &lock_key);
        let _shadow_guard = shadow_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mutation_lock = Self::per_repo_lock(&self.mutation_locks, &lock_key);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        let created = self.store.create_repo(cfg)?;
        if let Err(err) = self.dp.ensure_repo(EnsureRepoRequest {
            owner: created.owner.clone(),
            name: created.name.clone(),
            default_branch: created.default_branch.clone(),
            bundle_uri: created.bundle_uri.clone(),
        }) {
            // Roll back CP state so a failed Data Plane ensure_repo never
            // leaves a half-created repository that 409s every retry. Only
            // delete when the stored config still matches the created snapshot
            // so a concurrent partial patch is never removed.
            return match self.store.get_repo(&created.owner, &created.name) {
                Ok(current) if current == created => {
                    match self.store.delete_repo(&created.owner, &created.name) {
                        Ok(_) => {
                            self.prune_repo_locks(&created.owner, &created.name);
                            Err(err.into())
                        }
                        Err(rollback_err) => Err(CpError::Storage(format!(
                            "data plane ensure_repo failed: {err}; rollback failed: {rollback_err}"
                        ))),
                    }
                }
                Ok(_) => Err(CpError::Storage(format!(
                    "data plane ensure_repo failed: {err}; rollback skipped: repository config changed concurrently"
                ))),
                Err(rollback_err) => Err(CpError::Storage(format!(
                    "data plane ensure_repo failed: {err}; rollback failed: {rollback_err}"
                ))),
            };
        }
        Ok(created)
    }

    /// Partial repo update (#21): validate multi-DP placement when a node is
    /// (re)assigned, persist atomically via the store, then reconcile the bare
    /// Data Plane repository so `default_branch` / `bundle_uri` apply at once.
    pub fn update_repo(
        &self,
        owner: &str,
        name: &str,
        patch: &graft_core::model::RepoPatch,
    ) -> CpResult<RepoConfig> {
        if let Some(node) = &patch.data_plane_node_id {
            let node_id = node.trim();
            if !node_id.is_empty() {
                self.nodes.check_creatable(node_id)?;
            }
        }
        let lock = self.repo_shadow_lock(&format!("{owner}/{name}"));
        let _guard = lock.lock().expect("shadow lock poisoned");
        let mutation_lock = self.repo_mutation_lock(owner, name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        let old = self.store.get_repo(owner, name)?;
        let old_shadow = self.store.stored_shadow(owner, name).unwrap_or(None);
        let updated = self.store.update_repo(owner, name, patch)?;
        if let Err(err) = self.dp.ensure_repo(EnsureRepoRequest {
            owner: updated.owner.clone(),
            name: updated.name.clone(),
            default_branch: updated.default_branch.clone(),
            bundle_uri: updated.bundle_uri.clone(),
        }) {
            // Roll back CP state so a failed Data Plane ensure_repo never
            // leaves the patched config persisted without the DP applying it.
            return match self.store.restore_repo_config(&old, old_shadow.as_ref()) {
                Ok(()) => Err(err.into()),
                Err(rollback_err) => Err(CpError::Storage(format!(
                    "data plane ensure_repo failed: {err}; rollback failed: {rollback_err}"
                ))),
            };
        }
        Ok(updated)
    }

    /// Admin unregister: remove CP state only. The Data Plane ODB is preserved.
    pub fn delete_repo(&self, owner: &str, name: &str) -> CpResult<String> {
        let deleted = self.store.delete_repo(owner, name)?;
        // Reclaim per-repo lock entries for the deleted coordinate.
        self.prune_repo_locks(owner, name);
        Ok(deleted)
    }

    /// Build the whole-daemon observability document without cloning change
    /// lists or shadow history.
    #[must_use]
    pub fn daemon_metrics(&self) -> DaemonMetrics {
        let rows = self.store.metrics_rows();
        let mut totals = RepoMetrics::default();
        let mut repos = Vec::with_capacity(rows.len());
        let mut unhealthy_peers = Vec::new();
        let mut staged_peers = Vec::new();

        for row in rows {
            let m = &row.snapshot.counters;
            totals.git_fetches = totals.git_fetches.saturating_add(m.git_fetches);
            totals.git_pushes = totals.git_pushes.saturating_add(m.git_pushes);
            totals.changes_queued = totals.changes_queued.saturating_add(m.changes_queued);
            totals.lands_ok = totals.lands_ok.saturating_add(m.lands_ok);
            totals.lands_failed = totals.lands_failed.saturating_add(m.lands_failed);
            totals.train_executes = totals.train_executes.saturating_add(m.train_executes);
            totals.peer_reconcile_ok = totals.peer_reconcile_ok.saturating_add(m.peer_reconcile_ok);
            totals.peer_reconcile_failed = totals
                .peer_reconcile_failed
                .saturating_add(m.peer_reconcile_failed);
            totals.peer_pushes = totals.peer_pushes.saturating_add(m.peer_pushes);
            totals.peer_fast_forwards = totals
                .peer_fast_forwards
                .saturating_add(m.peer_fast_forwards);
            totals.peer_diverged = totals.peer_diverged.saturating_add(m.peer_diverged);
            totals.shadow_sync_ok = totals.shadow_sync_ok.saturating_add(m.shadow_sync_ok);
            totals.shadow_sync_failed = totals
                .shadow_sync_failed
                .saturating_add(m.shadow_sync_failed);
            totals.quarantine_rejected = totals
                .quarantine_rejected
                .saturating_add(m.quarantine_rejected);
            totals.staging_cleanup_failed = totals
                .staging_cleanup_failed
                .saturating_add(m.staging_cleanup_failed);
            totals.bundle_budget_skipped = totals
                .bundle_budget_skipped
                .saturating_add(m.bundle_budget_skipped);
            totals.bundle_bytes_reclaimed = totals
                .bundle_bytes_reclaimed
                .saturating_add(m.bundle_bytes_reclaimed);

            if row.is_primary_upstream
                && let Some(p) = row.snapshot.peer.as_ref()
            {
                let unhealthy = p.consecutive_failures > 0
                    || matches!(p.state, PeerSyncState::Diverged {})
                    || matches!(p.state, PeerSyncState::Failed {});
                if unhealthy {
                    unhealthy_peers.push(row.snapshot.repo.clone());
                }
                if !p.staged_oid.is_empty() {
                    let age = p.staged_at.as_ref().map_or(0, |t| {
                        timex::now().unix_seconds().saturating_sub(t.unix_seconds())
                    });
                    staged_peers.push(StagedPeerSummary {
                        repo: row.snapshot.repo.clone(),
                        branch: p.branch.clone(),
                        staged_oid: p.staged_oid.clone(),
                        staged_at: p.staged_at.clone(),
                        staged_age_secs: age,
                    });
                }
            }

            repos.push(row.snapshot);
        }

        let (webhook_delivered, webhook_failed, webhook_dropped) = self.store.webhook_stats();
        DaemonMetrics {
            version: graft_core::BUILD_VERSION.to_string(),
            commit: graft_core::BUILD_GIT_SHA.to_string(),
            role: self.role.clone(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            totals,
            repos,
            unhealthy_peers,
            staged_peers,
            runtime: RuntimeMetrics {
                overflow_active: self.telemetry.overflow_active.load(Ordering::Relaxed) as u64,
                sse_active: self.telemetry.sse_active.load(Ordering::Relaxed) as u64,
                http_auth_denied: self.telemetry.http_auth_denied.load(Ordering::Relaxed),
                http_5xx: self.telemetry.http_5xx.load(Ordering::Relaxed),
                sse_dropped_events: self.store.sse_dropped_events(),
                webhook_delivered,
                webhook_failed,
                webhook_dropped,
            },
        }
    }

    /// Evaluate daemon readiness for `GET /readyz` (#41).
    /// Returns `(ready, json_body)` without leaking repository names.
    #[must_use]
    pub fn readiness(&self) -> (bool, serde_json::Value) {
        let store_ok =
            !self.store.data_dir().as_os_str().is_empty() && self.store.data_dir().is_dir();
        let repos_count = self.store.list_repos().len();
        let dp_nodes = self.nodes.list();
        let dp_ok = dp_nodes.is_empty()
            || dp_nodes
                .iter()
                .any(|n| !matches!(n.status, DataPlaneNodeStatus::Unhealthy {}));
        let ready = store_ok && dp_ok;
        let body = serde_json::json!({
            "ok": ready,
            "ready": ready,
            "role": self.role,
            "version": graft_core::BUILD_VERSION,
            "commit": graft_core::BUILD_GIT_SHA,
            "uptime_secs": self.started_at.elapsed().as_secs(),
            "repos": repos_count,
            "dp_nodes": dp_nodes.len(),
            "checks": {
                "store": if store_ok { "ok" } else { "unavailable" },
                "data_plane": if dp_ok { "ok" } else { "unhealthy" },
            },
        });
        (ready, body)
    }

    /// Record an HTTP 401/403 denial without ever logging secrets.
    pub fn record_auth_denied(&self, status: u16, method: &str, path: &str) {
        self.telemetry
            .http_auth_denied
            .fetch_add(1, Ordering::Relaxed);
        timex::log_line(format!("auth_denied status={status} {method} {path}"));
    }

    /// Record an HTTP 5xx response.
    pub fn record_http_5xx(&self) {
        self.telemetry.http_5xx.fetch_add(1, Ordering::Relaxed);
    }

    /// Best-effort durable counter increment; metrics must never break the
    /// primary operation, so persistence errors are logged but not propagated.
    fn count_metric(&self, owner: &str, name: &str, apply: impl FnOnce(&mut RepoMetrics)) {
        if let Err(e) = self.store.bump_metrics(owner, name, apply) {
            timex::log_line(format!("metrics persist {owner}/{name} failed: {e}"));
        }
    }

    /// Non-blocking counter increment for hot read-only authorization paths;
    /// deltas stay in memory and piggyback on the next durable runtime write.
    fn count_metric_deferred(&self, owner: &str, name: &str, apply: impl FnOnce(&mut RepoMetrics)) {
        if let Err(e) = self.store.bump_metrics_deferred(owner, name, apply) {
            timex::log_line(format!("metrics defer {owner}/{name} failed: {e}"));
        }
    }

    // -- multi-DP node registry admin (#17) --------------------------------

    /// Register or update a Data Plane node.
    pub fn register_node(&self, node: DataPlaneNode) -> CpResult<DataPlaneNode> {
        self.nodes.register(node)
    }

    /// List registered nodes sorted by id.
    #[must_use]
    pub fn list_nodes(&self) -> Vec<DataPlaneNode> {
        self.nodes.list()
    }

    /// Refresh a node heartbeat (and recover it to active unless draining).
    pub fn heartbeat_node(&self, id: &str) -> CpResult<DataPlaneNode> {
        self.nodes.heartbeat(id)
    }

    /// Drain a node: existing repos keep serving, new pins are rejected.
    pub fn drain_node(&self, id: &str) -> CpResult<DataPlaneNode> {
        self.nodes.drain(id)
    }

    pub(crate) fn load_trusted_policy(
        &self,
        cfg: &RepoConfig,
        base_oid: &str,
        git_env: &[String],
    ) -> TrustedPolicy {
        let mut map = self.load_trusted_policies_batch(cfg, &[base_oid], git_env);
        map.remove(base_oid)
            .map(|arc| (*arc).clone())
            .unwrap_or_else(|| build_trusted_policy(cfg, "", "", ""))
    }

    /// Strict fail-closed policy loader for `/scan`: reuses `policy_cache` on
    /// warm `(repo, base_oid, config_digest)` with zero extra DP RPCs, validates
    /// `.graft/policy.json` via `read_blob` on first strict access (rejecting
    /// empty, malformed, non-blob, and >4 MiB overlays), and propagates DP errors.
    pub(crate) fn load_trusted_policy_strict(
        &self,
        cfg: &RepoConfig,
        base_oid: &str,
    ) -> CpResult<TrustedPolicy> {
        if base_oid.is_empty() || base_oid == ZERO_OID {
            return Ok(build_trusted_policy(cfg, "", "", ""));
        }
        let key = PolicyCacheKey {
            repo: cfg.full_name(),
            base_oid: base_oid.to_string(),
            config_digest: policy_config_digest(cfg),
        };
        let cached = self.policy_cache.lock().expect("policy cache").get(&key);
        if let Some((tp, true)) = cached {
            return Ok((*tp).clone());
        }
        let pb = self.dp.read_blob(ReadBlobRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            rev: base_oid.into(),
            path: ".graft/policy.json".into(),
            git_env: Vec::new(),
        })?;
        if pb.found {
            parse_policy_file_strict(&pb.content).map_err(|e| CpError::invalid(e.to_string()))?;
        }
        let tp = if let Some((tp, _)) = cached {
            tp
        } else {
            let items = ["schema/core-paths.txt", ".gitattributes"]
                .map(|p| BlobRef {
                    rev: base_oid.into(),
                    path: p.into(),
                })
                .into();
            let blobs = self
                .dp
                .batch_read_blobs(BatchReadBlobsRequest {
                    owner: cfg.owner.clone(),
                    name: cfg.name.clone(),
                    git_env: Vec::new(),
                    items,
                    max_bytes: 0,
                })?
                .blobs;
            let get = |i: usize| blobs.get(i).filter(|b| b.found).map_or("", |b| &b.content);
            let raw_policy = if pb.found { pb.content.as_str() } else { "" };
            Arc::new(build_trusted_policy(cfg, get(0), get(1), raw_policy))
        };
        self.policy_cache
            .lock()
            .expect("policy cache")
            .insert(key, Arc::clone(&tp), true);
        Ok((*tp).clone())
    }

    /// Batch-load [`TrustedPolicy`] for many distinct `base_oid`s in a single
    /// `dp.batch_read_blobs` RPC for all cache-missed bases (eliminates serial
    /// per-base git forks on paginated `/persona/pulls` listings).
    pub(crate) fn load_trusted_policies_batch(
        &self,
        cfg: &RepoConfig,
        base_oids: &[&str],
        git_env: &[String],
    ) -> HashMap<String, Arc<TrustedPolicy>> {
        const POLICY_PATHS: [&str; 3] = [
            "schema/core-paths.txt",
            ".gitattributes",
            ".graft/policy.json",
        ];
        let mut out: HashMap<String, Arc<TrustedPolicy>> = HashMap::with_capacity(base_oids.len());
        let repo = cfg.full_name();
        let config_digest = policy_config_digest(cfg);
        let mut missed: Vec<(String, PolicyCacheKey)> = Vec::new();
        {
            let mut cache = self.policy_cache.lock().expect("policy cache poisoned");
            for &base in base_oids {
                if out.contains_key(base) {
                    continue;
                }
                if base.is_empty() || base == ZERO_OID {
                    out.insert(
                        base.to_string(),
                        Arc::new(build_trusted_policy(cfg, "", "", "")),
                    );
                    continue;
                }
                let key = PolicyCacheKey {
                    repo: repo.clone(),
                    base_oid: base.to_string(),
                    config_digest,
                };
                if let Some((hit, _)) = cache.get(&key) {
                    out.insert(base.to_string(), hit);
                } else {
                    missed.push((base.to_string(), key));
                }
            }
        }
        if missed.is_empty() {
            return out;
        }
        let mut items = Vec::with_capacity(missed.len() * POLICY_PATHS.len());
        for (base, _) in &missed {
            for p in POLICY_PATHS {
                items.push(BlobRef {
                    rev: base.clone(),
                    path: p.to_string(),
                });
            }
        }
        let blobs_res = self.dp.batch_read_blobs(BatchReadBlobsRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            git_env: git_env.to_vec(),
            items,
            max_bytes: 0,
        });
        let (blobs_ok, blobs) = match blobs_res {
            Ok(r) => (true, r.blobs),
            Err(_) => (false, Vec::new()),
        };
        let mut cache = self.policy_cache.lock().expect("policy cache poisoned");
        for (idx, (base, key)) in missed.into_iter().enumerate() {
            let mut raw = ["", "", ""];
            let start = idx * POLICY_PATHS.len();
            for (j, slot) in raw.iter_mut().enumerate() {
                if let Some(b) = blobs.get(start + j)
                    && b.found
                {
                    *slot = b.content.as_str();
                }
            }
            let tp = Arc::new(build_trusted_policy(cfg, raw[0], raw[1], raw[2]));
            if blobs_ok {
                cache.insert(key, Arc::clone(&tp), false);
            }
            out.insert(base, tp);
        }
        out
    }

    /// Check whether an authenticated GitHub webhook delivery id was already
    /// successfully processed recently.
    pub fn has_webhook_delivery(&self, repo_key: &str, delivery_id: &str) -> bool {
        let id = delivery_id.trim();
        !id.is_empty()
            && self
                .webhook_deliveries
                .lock()
                .expect("webhook delivery dedup poisoned")
                .1
                .contains(&format!("{repo_key}:{id}"))
    }

    /// Record an authenticated GitHub webhook delivery id after successful
    /// handling so transient 5xx failures remain retryable.
    pub fn record_webhook_delivery(&self, repo_key: &str, delivery_id: &str) {
        let id = delivery_id.trim();
        if id.is_empty() {
            return;
        }
        let key = format!("{repo_key}:{id}");
        let mut g = self
            .webhook_deliveries
            .lock()
            .expect("webhook delivery dedup poisoned");
        if g.1.insert(key.clone()) {
            if g.0.len() >= WEBHOOK_DELIVERY_DEDUP_MAX
                && let Some(old) = g.0.pop_front()
            {
                g.1.remove(&old);
            }
            g.0.push_back(key);
        }
    }

    /// Authorize a Data Plane Git operation and build the virtual-ref view.
    ///
    /// The raw `Authorization` header in `req.authorization` is verified
    /// against the token registry; the client-supplied `actor` string is never
    /// trusted for identity. Returns `auth_status` 200/401/403/404 and the
    /// server-bound [`Principal`] on success.
    pub fn authorize_git(&self, req: AuthorizeGitRequest) -> CpResult<AuthorizeGitResponse> {
        let resp = self.authorize_git_verdict(&req)?;
        // Count only authorizations that were actually granted. Smart HTTP
        // calls authorize once for info/refs and once for the service RPC;
        // each is a genuine Git service invocation.
        if resp.allowed {
            match req.service.as_str() {
                "git-receive-pack" => {
                    self.count_metric_deferred(&req.owner, &req.name, |m| m.git_pushes += 1);
                }
                "git-upload-pack" | "git-upload-archive" | "git-bundle-read" => {
                    self.count_metric_deferred(&req.owner, &req.name, |m| m.git_fetches += 1);
                }
                _ => {}
            }
        }
        Ok(resp)
    }

    fn authorize_git_verdict(&self, req: &AuthorizeGitRequest) -> CpResult<AuthorizeGitResponse> {
        let cfg = match self.store.get_repo(&req.owner, &req.name) {
            Ok(cfg) => cfg,
            Err(CpError::NotFound(_)) => {
                return Ok(AuthorizeGitResponse {
                    allowed: false,
                    reason: "repository not found".to_string(),
                    default_branch: String::new(),
                    mode: graft_core::model::RepoModeKind::Primary,
                    hide_ref_prefixes: Vec::new(),
                    bundle_uri: String::new(),
                    read_through_upstream: String::new(),
                    principal: None,
                    auth_status: 404,
                });
            }
            Err(e) => return Err(e),
        };

        let required_role = match req.service.as_str() {
            "git-receive-pack" => Role::Write,
            // upload-pack / upload-archive / bundle-read need Read.
            _ => Role::Read,
        };
        let read_through_upstream = if req.service == "git-upload-pack"
            && matches!(
                cfg.mode,
                graft_core::model::RepoModeKind::ShadowReadOnly
                    | graft_core::model::RepoModeKind::ShadowWriteThrough
            )
            && !cfg.upstream_url.is_empty()
            && graft_core::model::validate_repo_upstream_url(&cfg.upstream_url).is_ok()
        {
            cfg.upstream_url.clone()
        } else {
            String::new()
        };

        // Verify the presented credential (if any).
        let presented = self
            .tokens
            .authenticate_header(Some(req.authorization.as_str()));
        let base = AuthorizeGitResponse {
            allowed: true,
            reason: String::new(),
            default_branch: cfg.default_branch.clone(),
            mode: cfg.mode,
            hide_ref_prefixes: cfg.hide_ref_prefixes.clone(),
            bundle_uri: cfg.bundle_uri.clone(),
            read_through_upstream,
            principal: None,
            auth_status: 200,
        };

        // Opt-in public read-only static bundle access (`list`, `base.bundle`,
        // `inc-*.bundle`) for public mirrors / GitHub-hosted CI runners. Only
        // applies to the dedicated `git-bundle-read` service when no invalid
        // credential header was presented.
        if req.service == "git-bundle-read"
            && matches!(
                cfg.bundle_access,
                graft_core::model::BundleAccess::PublicRead {}
            )
            && presented.is_none()
            && req.authorization.trim().is_empty()
        {
            let mut public_resp = base;
            public_resp.reason = "public_bundle_read".to_string();
            return Ok(public_resp);
        }

        match self.auth_mode {
            AuthMode::Strict {} => {
                let Some(rec) = presented else {
                    return Ok(AuthorizeGitResponse {
                        allowed: false,
                        reason: "authentication required".to_string(),
                        auth_status: 401,
                        ..base
                    });
                };
                if !repo_scope_allows(&rec.repos, &req.owner, &req.name) {
                    return Ok(AuthorizeGitResponse {
                        allowed: false,
                        reason: format!(
                            "token {} has no scope for {}/{}",
                            rec.id, req.owner, req.name
                        ),
                        auth_status: 403,
                        principal: Some(rec.principal.clone()),
                        ..base
                    });
                }
                if !role_at_least(rec.role, required_role) {
                    return Ok(AuthorizeGitResponse {
                        allowed: false,
                        reason: format!(
                            "role {:?} insufficient for {} (needs {:?})",
                            rec.role, req.service, required_role
                        ),
                        auth_status: 403,
                        principal: Some(rec.principal.clone()),
                        ..base
                    });
                }
                Ok(AuthorizeGitResponse {
                    principal: Some(rec.principal),
                    ..base
                })
            }
            AuthMode::DevOpen {} => {
                // Presented credentials are authoritative: valid tokens bind
                // their real principal and must satisfy repo scope/role, while
                // invalid headers never fall back to the DevOpen principal.
                if let Some(rec) = presented {
                    if !repo_scope_allows(&rec.repos, &req.owner, &req.name) {
                        return Ok(AuthorizeGitResponse {
                            allowed: false,
                            reason: format!(
                                "token {} has no scope for {}/{}",
                                rec.id, req.owner, req.name
                            ),
                            auth_status: 403,
                            principal: Some(rec.principal.clone()),
                            ..base
                        });
                    }
                    if !role_at_least(rec.role, required_role) {
                        return Ok(AuthorizeGitResponse {
                            allowed: false,
                            reason: format!(
                                "role {:?} insufficient for {} (needs {:?})",
                                rec.role, req.service, required_role
                            ),
                            auth_status: 403,
                            principal: Some(rec.principal.clone()),
                            ..base
                        });
                    }
                    return Ok(AuthorizeGitResponse {
                        principal: Some(rec.principal),
                        ..base
                    });
                }
                if !req.authorization.trim().is_empty() {
                    return Ok(AuthorizeGitResponse {
                        allowed: false,
                        reason: "invalid credentials".to_string(),
                        auth_status: 401,
                        ..base
                    });
                }
                if self.has_any_token() {
                    return Ok(AuthorizeGitResponse {
                        allowed: false,
                        reason: "authentication required".to_string(),
                        auth_status: 401,
                        ..base
                    });
                }
                Ok(AuthorizeGitResponse {
                    principal: Some(Principal {
                        kind: PrincipalKind::Human,
                        login: "dev".to_string(),
                        agent_id: String::new(),
                        machine_id: String::new(),
                        session_id: String::new(),
                        role: Some(DEV_OPEN_ROLE),
                    }),
                    ..base
                })
            }
        }
    }

    // -- protected-path approvals (#29) -----------------------------------

    /// Issue a one-time approval bound to `(owner, name, spec.ref, spec.head)`.
    ///
    /// Returns the raw token exactly once; only its SHA-256 digest is stored.
    pub fn issue_approval(
        &self,
        owner: &str,
        name: &str,
        spec: ApprovalSpec<'_>,
        issued_by: Principal,
    ) -> CpResult<(String, ProtectedApproval)> {
        if self.store.get_repo(owner, name).is_err() {
            return Err(CpError::NotFound(format!("{owner}/{name}")));
        }
        let raw = try_generate_raw_token().map_err(CpError::storage)?;
        let now = Timestamp::now_utc();
        let expires = Timestamp::from_unix_seconds(now.unix_seconds() + spec.ttl_secs.max(1));
        let id = format!("appr-{}-{}", std::process::id(), timex::unix_nanos());
        let approval = ProtectedApproval {
            id,
            owner: owner.to_string(),
            name: name.to_string(),
            ref_name: spec.ref_name.to_string(),
            head_oid: spec.head_oid.to_string(),
            token_sha256: hash_token(&raw),
            issued_by,
            created_at: now,
            expires_at: expires,
            reason: spec.reason.to_string(),
            consumed: false,
        };
        self.store.add_approval(approval.clone())?;
        Ok((raw, approval))
    }

    /// Create a new token, persisting atomically when `tokens.json` is bound,
    /// and return the raw secret exactly once.
    pub fn create_token(
        &self,
        login: &str,
        role: Role,
        repos: Vec<String>,
        kind: PrincipalKind,
    ) -> CpResult<(String, TokenRecord)> {
        crate::auth::validate_repo_scopes(&repos).map_err(CpError::invalid)?;
        let raw = try_generate_raw_token().map_err(CpError::storage)?;
        let id = format!("tok-{}", timex::unix_nanos());
        let record = self
            .tokens
            .try_register_raw(id, &raw, login, kind, role, repos)
            .map_err(CpError::storage)?;
        Ok((raw, record))
    }

    /// Revoke an active token by id (persists to `tokens.json` when bound).
    pub fn revoke_token(&self, id: &str) -> CpResult<bool> {
        if id == "env-admin" {
            return Err(CpError::invalid(
                "bootstrap env-admin token cannot be revoked via API; rotate GRAFT_ADMIN_TOKEN",
            ));
        }
        self.tokens.revoke(id).map_err(CpError::storage)
    }

    // -- evaluation --------------------------------------------------------

    /// Compute base-pinned mergeability, touched paths, blast radius, hotspots.
    pub fn evaluate_change(
        &self,
        owner: &str,
        name: &str,
        git_env: &[String],
        c: Change,
    ) -> CpResult<(Change, TrustedPolicy)> {
        let cfg = self.store.get_repo(owner, name)?;
        let target = change_target_branch(&c, &cfg).to_string();
        if is_hidden_target_branch(&target, &cfg.hide_ref_prefixes) {
            return Err(CpError::invalid(format!(
                "target branch {target} is in a reserved or hidden namespace"
            )));
        }
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{target}"),
            git_env: git_env.to_vec(),
        })?;
        let tp = self.load_trusted_policy(&cfg, &base_res.oid, git_env);
        if c.head_oid.is_empty() || c.head_oid == ZERO_OID {
            let evaluated = self.finalize_evaluated_change(
                EvalPrefetch {
                    owner,
                    name,
                    git_env,
                    target: &target,
                    base_found: false,
                    base_oid: "",
                    diff: None,
                    tp: &tp,
                },
                c,
            )?;
            return Ok((evaluated, tp));
        }
        if !base_res.found || base_res.oid.is_empty() {
            let diff = self
                .dp
                .diff(DiffRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    base: String::new(),
                    head: c.head_oid.clone(),
                    git_env: git_env.to_vec(),
                    mode: DiffMode::FallbackTwoDot {},
                })
                .ok();
            let evaluated = self.finalize_evaluated_change(
                EvalPrefetch {
                    owner,
                    name,
                    git_env,
                    target: &target,
                    base_found: false,
                    base_oid: "",
                    diff: diff.as_ref(),
                    tp: &tp,
                },
                c,
            )?;
            return Ok((evaluated, tp));
        }
        let diff = self
            .dp
            .diff(DiffRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                base: base_res.oid.clone(),
                head: c.head_oid.clone(),
                git_env: git_env.to_vec(),
                mode: DiffMode::FallbackTwoDot {},
            })
            .ok();
        let evaluated = self.finalize_evaluated_change(
            EvalPrefetch {
                owner,
                name,
                git_env,
                target: &target,
                base_found: true,
                base_oid: &base_res.oid,
                diff: diff.as_ref(),
                tp: &tp,
            },
            c,
        )?;
        Ok((evaluated, tp))
    }

    /// Complete change evaluation from an already-resolved target base and
    /// optional diff so hook paths never issue duplicate `resolve_ref`/`diff`
    /// Data Plane RPCs.
    fn finalize_evaluated_change(
        &self,
        input: EvalPrefetch<'_>,
        mut c: Change,
    ) -> CpResult<Change> {
        let EvalPrefetch {
            owner,
            name,
            git_env,
            target,
            base_found,
            base_oid,
            diff,
            tp,
        } = input;
        if c.head_oid.is_empty() || c.head_oid == ZERO_OID {
            c.mergeability = Mergeability {
                kind: MergeabilityKind::Unchecked,
                reason: "missing head commit".to_string(),
                ..zero_mergeability()
            };
            return Ok(c);
        }
        if !base_found || base_oid.is_empty() {
            if let Some(diff) = diff {
                apply_diff_blast(tp, &mut c, &diff.all, &diff.deleted);
            }
            c.mergeability = Mergeability {
                kind: MergeabilityKind::Unchecked,
                head_oid: c.head_oid.clone(),
                reason: format!("target branch {target} does not exist"),
                ..zero_mergeability()
            };
            return Ok(c);
        }
        c.base_oid = base_oid.to_string();
        if let Some(diff) = diff {
            apply_diff_blast(tp, &mut c, &diff.all, &diff.deleted);
        }
        let batch = self.dp.batch_merge_tree(BatchMergeTreeRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            git_env: git_env.to_vec(),
            jobs: vec![MergeTreeJob {
                merge_base: String::new(),
                tree_a: base_oid.to_string(),
                tree_b: c.head_oid.clone(),
                resolutions: Vec::new(),
            }],
        });
        let mr = match batch {
            Ok(b) if !b.results.is_empty() && b.results[0].error.is_empty() => b.results[0].clone(),
            Ok(b) => {
                let reason = b
                    .results
                    .first()
                    .map(|r| r.error.clone())
                    .unwrap_or_default();
                c.mergeability = Mergeability {
                    kind: MergeabilityKind::Unchecked,
                    base_oid: base_oid.to_string(),
                    head_oid: c.head_oid.clone(),
                    reason,
                    ..zero_mergeability()
                };
                return Ok(c);
            }
            Err(e) => {
                c.mergeability = Mergeability {
                    kind: MergeabilityKind::Unchecked,
                    base_oid: base_oid.to_string(),
                    head_oid: c.head_oid.clone(),
                    reason: e.to_string(),
                    ..zero_mergeability()
                };
                return Ok(c);
            }
        };

        if mr.clean {
            c.mergeability = Mergeability {
                kind: MergeabilityKind::Clean,
                base_oid: base_oid.to_string(),
                head_oid: c.head_oid.clone(),
                result_tree_oid: mr.tree_oid,
                ..zero_mergeability()
            };
        } else {
            let mechanical = is_mechanical_only(tp, &mr.conflict_paths);
            c.mergeability = Mergeability {
                kind: MergeabilityKind::Conflict,
                base_oid: base_oid.to_string(),
                head_oid: c.head_oid.clone(),
                result_tree_oid: mr.tree_oid,
                conflict_paths: mr.conflict_paths,
                mechanical_only: mechanical,
                reason: String::new(),
            };
        }
        Ok(c)
    }

    // -- radar -------------------------------------------------------------

    /// Detect path overlaps and pairwise merge conflicts via batched DP RPCs.
    pub fn build_radar(&self, owner: &str, name: &str) -> CpResult<RadarReport> {
        let cfg = self.store.get_repo(owner, name)?;
        let base_res = self
            .dp
            .resolve_ref(ResolveRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: format!("refs/heads/{}", cfg.default_branch),
                git_env: Vec::new(),
            })
            .ok();
        let base_oid = base_res.as_ref().map(|r| r.oid.clone()).unwrap_or_default();
        let base_found = base_res.as_ref().is_some_and(|r| r.found);
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);

        let changes = self.active_changes(owner, name)?;
        let repo_key = cfg.full_name();
        let radar_key = RadarCacheKey {
            base_oid: base_oid.clone(),
            policy_hash: tp.policy_hash.clone(),
            changes: changes
                .iter()
                .map(|c| RadarCacheChange {
                    number: c.number,
                    head_oid: c.head_oid.clone(),
                    state: c.state,
                    title: c.title.clone(),
                    target_branch: c.target_branch.clone(),
                    touched_paths: c.touched_paths.len(),
                    deleted_paths: c.deleted_paths.len(),
                    core_paths: c.core_paths.len(),
                })
                .collect(),
        };
        if let Some((cached_key, cached_rep)) = self
            .radar_cache
            .read()
            .expect("radar cache poisoned")
            .get(&repo_key)
            && *cached_key == radar_key
        {
            return Ok((**cached_rep).clone());
        }

        // Singleflight per repo + global concurrency cap: concurrent misses
        // wait on the first computation and immediately read the cached report.
        let sf_lock = Self::per_repo_lock(&self.radar_locks, &repo_key);
        let _sf = sf_lock.lock().expect("radar singleflight poisoned");
        if let Some((cached_key, cached_rep)) = self
            .radar_cache
            .read()
            .expect("radar cache poisoned")
            .get(&repo_key)
            && *cached_key == radar_key
        {
            return Ok((**cached_rep).clone());
        }
        let _permit = self.analysis_gate.acquire();

        let mut path_sets: Vec<HashSet<&str>> = Vec::with_capacity(changes.len());
        let mut hotspots: BTreeMap<String, Vec<i64>> = BTreeMap::new();
        for c in &changes {
            let set: HashSet<&str> = c.touched_paths.iter().map(String::as_str).collect();
            path_sets.push(set);
            for h in &c.hotspot_hits {
                hotspots.entry(h.clone()).or_default().push(c.number);
            }
        }

        let mut cands: Vec<Candidate> = Vec::new();
        for i in 0..changes.len() {
            for j in (i + 1)..changes.len() {
                let shared =
                    intersect_sorted_capped(&path_sets[i], &path_sets[j], MAX_RADAR_SHARED_PATHS);
                if shared.is_empty() {
                    continue;
                }
                cands.push(Candidate {
                    idx_a: i,
                    idx_b: j,
                    pair: OverlapPair {
                        change_a: changes[i].number,
                        change_b: changes[j].number,
                        title_a: changes[i].title.clone(),
                        title_b: changes[j].title.clone(),
                        shared_paths: shared,
                        conflict: OverlapConflict::None {},
                        conflict_paths: Vec::new(),
                    },
                });
            }
        }

        if base_found && !cands.is_empty() {
            let known_connected = |c: &Change| {
                c.mergeability.base_oid == base_oid
                    && c.mergeability.head_oid == c.head_oid
                    && matches!(
                        c.mergeability.kind,
                        MergeabilityKind::Clean | MergeabilityKind::Conflict
                    )
            };
            let mut need_stage1 = IdxSet::new();
            let mut need_mb = IdxSet::new();
            for c in &cands {
                need_stage1.insert(c.idx_a);
                need_mb.insert(c.idx_b);
                if !known_connected(&changes[c.idx_a]) {
                    need_mb.insert(c.idx_a);
                }
            }
            let mut mb_by_idx = HashMap::new();
            let mut tree_by_idx = HashMap::new();
            let mut stage1_indices = Vec::new();
            let mut stage1_jobs = Vec::new();
            let mut mb_vec: Vec<usize> = need_mb.into_iter().collect();
            mb_vec.sort_unstable();
            for (idx, mb) in self.prefetch_merge_bases(owner, name, &base_oid, &changes, &mb_vec) {
                if let Some(merge_base) = mb {
                    mb_by_idx.insert(idx, merge_base);
                }
            }
            let mut s1_vec: Vec<usize> = need_stage1.into_iter().collect();
            s1_vec.sort_unstable();
            for idx in s1_vec {
                let c = &changes[idx];
                if c.head_oid.is_empty() || (!known_connected(c) && !mb_by_idx.contains_key(&idx)) {
                    continue;
                }
                stage1_indices.push(idx);
                stage1_jobs.push(MergeTreeJob {
                    merge_base: String::new(),
                    tree_a: base_oid.clone(),
                    tree_b: c.head_oid.clone(),
                    resolutions: Vec::new(),
                });
            }
            if !stage1_jobs.is_empty()
                && let Ok(r1) = self.dp.batch_merge_tree(BatchMergeTreeRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    git_env: Vec::new(),
                    jobs: stage1_jobs,
                })
            {
                for (k, res) in r1.results.iter().enumerate() {
                    if res.clean && !res.tree_oid.is_empty() {
                        tree_by_idx.insert(stage1_indices[k], res.tree_oid.clone());
                    }
                }
            }

            let mut stage2_cand_idx: Vec<usize> = Vec::new();
            let mut stage2_jobs: Vec<MergeTreeJob> = Vec::new();
            for (k, c) in cands.iter().enumerate() {
                let Some(tree_a) = tree_by_idx.get(&c.idx_a) else {
                    continue;
                };
                let Some(mb_b) = mb_by_idx.get(&c.idx_b) else {
                    continue;
                };
                let head_b = changes[c.idx_b].head_oid.clone();
                if head_b.is_empty() {
                    continue;
                }
                stage2_cand_idx.push(k);
                stage2_jobs.push(MergeTreeJob {
                    merge_base: mb_b.clone(),
                    tree_a: tree_a.clone(),
                    tree_b: head_b,
                    resolutions: Vec::new(),
                });
            }
            if !stage2_jobs.is_empty()
                && let Ok(r2) = self.dp.batch_merge_tree(BatchMergeTreeRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    git_env: Vec::new(),
                    jobs: stage2_jobs,
                })
            {
                for (k, res) in r2.results.iter().enumerate() {
                    if res.error.is_empty() && !res.clean {
                        let ci = stage2_cand_idx[k];
                        let mechanical = is_mechanical_only(&tp, &res.conflict_paths);
                        cands[ci].pair.conflict = if mechanical {
                            OverlapConflict::MechanicalOnly {}
                        } else {
                            OverlapConflict::SemanticConflict {}
                        };
                        cands[ci].pair.conflict_paths = res.conflict_paths.clone();
                    }
                }
            }
        }

        let pairs: Vec<OverlapPair> = cands.into_iter().map(|c| c.pair).collect();
        let mut contention: Vec<HotspotContention> = Vec::new();
        for (h, mut nums) in hotspots {
            if nums.len() >= 2 {
                nums.sort_unstable();
                contention.push(HotspotContention {
                    hotspot: h,
                    changes: nums,
                });
            }
        }
        contention.sort_by(|a, b| a.hotspot.cmp(&b.hotspot));

        let dangling_deletions = self.scan_dangling_deletions(owner, name, &changes);
        let budget_alerts = evaluate_budget_alerts(&tp, &changes, &contention);

        let report = RadarReport {
            repo: repo_key.clone(),
            base_branch: cfg.default_branch,
            base_oid,
            active_changes: changes.len() as i64,
            pair_overlaps: pairs,
            hotspot_contention: contention,
            dangling_deletions,
            budget_alerts,
            generated_at: timex::now(),
        };
        self.radar_cache
            .write()
            .expect("radar cache poisoned")
            .insert(repo_key, (radar_key, Arc::new(report.clone())));
        Ok(report)
    }

    /// Scan active changes for references to paths deleted by sibling changes (#28).
    fn scan_dangling_deletions(
        &self,
        owner: &str,
        name: &str,
        changes: &[Change],
    ) -> Vec<DanglingDeletionAlert> {
        let mut deletions: Vec<(&str, i64)> = Vec::new();
        for c in changes {
            for p in &c.deleted_paths {
                if !p.is_empty() {
                    deletions.push((p.as_str(), c.number));
                }
            }
        }
        if deletions.is_empty() {
            return Vec::new();
        }
        deletions.sort_unstable();
        deletions.dedup();

        let deleted_by_change: HashMap<i64, HashSet<&str>> = changes
            .iter()
            .map(|c| {
                (
                    c.number,
                    c.deleted_paths.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        let needle_sets: Vec<(&str, i64, DanglingNeedles)> = deletions
            .iter()
            .map(|(path, num)| (*path, *num, deleted_path_needles(path)))
            .collect();

        let mut alerts: Vec<DanglingDeletionAlert> = Vec::new();
        let mut direct_flagged: HashSet<(&str, i64, i64)> = HashSet::new();

        // 1) Direct overlap: sibling touches/modifies a path being deleted.
        let mut candidate_lists: Vec<Vec<&str>> = Vec::with_capacity(changes.len());
        let mut unique_reads: Vec<(&str, &str)> = Vec::new();
        let mut seen_reads: HashSet<(&str, &str)> = HashSet::new();

        for other in changes {
            let other_deleted = &deleted_by_change[&other.number];
            let other_touched: HashSet<&str> =
                other.touched_paths.iter().map(String::as_str).collect();
            if alerts.len() < MAX_DANGLING_ALERTS {
                for (del_path, del_by) in &deletions {
                    if *del_by == other.number || other_deleted.contains(*del_path) {
                        continue;
                    }
                    if other_touched.contains(*del_path) {
                        direct_flagged.insert((*del_path, *del_by, other.number));
                        alerts.push(DanglingDeletionAlert {
                            deleted_path: (*del_path).to_string(),
                            deleted_by: *del_by,
                            referenced_by: other.number,
                            reason: DanglingReferenceReason::TouchedDeletedPath {},
                        });
                        if alerts.len() >= MAX_DANGLING_ALERTS {
                            break;
                        }
                    }
                }
            }
            if alerts.len() >= MAX_DANGLING_ALERTS || other.head_oid.is_empty() {
                candidate_lists.push(Vec::new());
                continue;
            }
            let mut candidate_paths: Vec<&str> = other
                .touched_paths
                .iter()
                .map(String::as_str)
                .filter(|p| !p.is_empty() && !other_deleted.contains(*p))
                .collect();
            candidate_paths.sort_unstable();
            candidate_paths.dedup();
            candidate_paths.truncate(MAX_DANGLING_BLOBS_PER_CHANGE);
            for &p in &candidate_paths {
                if seen_reads.insert((other.head_oid.as_str(), p)) {
                    unique_reads.push((other.head_oid.as_str(), p));
                }
            }
            candidate_lists.push(candidate_paths);
        }

        // 2) Single batched content fetch across all unique sibling blobs.
        let mut fetched_blobs: HashMap<(&str, &str), String> = HashMap::new();
        if alerts.len() < MAX_DANGLING_ALERTS && !unique_reads.is_empty() {
            let items: Vec<BlobRef> = unique_reads
                .iter()
                .map(|&(rev, path)| BlobRef {
                    rev: rev.to_string(),
                    path: path.to_string(),
                })
                .collect();
            if let Ok(resp) = self.dp.batch_read_blobs(BatchReadBlobsRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                git_env: Vec::new(),
                items,
                max_bytes: MAX_DANGLING_BLOB_BYTES,
            }) {
                for ((rev, path), blob) in unique_reads.into_iter().zip(resp.blobs) {
                    if blob.found
                        && !blob.content.is_empty()
                        && blob.content.len() <= MAX_DANGLING_BLOB_BYTES
                        && !blob.content.as_bytes().contains(&0)
                    {
                        fetched_blobs.insert((rev, path), blob.content);
                    }
                }
            }
        }

        // 3) Deterministic needle matching against fetched sibling blobs.
        for (other, candidate_paths) in changes.iter().zip(candidate_lists.iter()) {
            if alerts.len() >= MAX_DANGLING_ALERTS || candidate_paths.is_empty() {
                continue;
            }
            let other_deleted = &deleted_by_change[&other.number];
            let blobs: Vec<(&str, &str)> = candidate_paths
                .iter()
                .filter_map(|&p| {
                    fetched_blobs
                        .get(&(other.head_oid.as_str(), p))
                        .map(|c| (p, c.as_str()))
                })
                .collect();

            for (del_path, del_by, needles) in &needle_sets {
                if alerts.len() >= MAX_DANGLING_ALERTS {
                    break;
                }
                if *del_by == other.number
                    || other_deleted.contains(*del_path)
                    || direct_flagged.contains(&(*del_path, *del_by, other.number))
                {
                    continue;
                }
                for &(ref_path, content) in &blobs {
                    if ref_path == *del_path {
                        continue;
                    }
                    let path_hit = needles
                        .path_needles
                        .iter()
                        .any(|n| blob_references_needle(content, n));
                    let local_hit = !needles.local_needles.is_empty()
                        && same_module_scope(del_path, ref_path)
                        && compatible_stem_lang(del_path, ref_path)
                        && needles
                            .local_needles
                            .iter()
                            .any(|n| blob_references_needle(content, n));
                    if path_hit || local_hit {
                        alerts.push(DanglingDeletionAlert {
                            deleted_path: (*del_path).to_string(),
                            deleted_by: *del_by,
                            referenced_by: other.number,
                            reason: DanglingReferenceReason::ContentReference {
                                referencing_path: ref_path.to_string(),
                            },
                        });
                        break;
                    }
                }
            }
        }

        alerts.sort_by(|a, b| {
            a.deleted_path
                .cmp(&b.deleted_path)
                .then_with(|| a.deleted_by.cmp(&b.deleted_by))
                .then_with(|| a.referenced_by.cmp(&b.referenced_by))
        });
        alerts
    }

    // -- train -------------------------------------------------------------

    fn train_candidates(&self, owner: &str, name: &str, cfg: &RepoConfig) -> CpResult<Vec<Change>> {
        let mut changes: Vec<Change> = self
            .active_changes(owner, name)?
            .into_iter()
            .filter(|c| change_target_branch(c, cfg) == cfg.default_branch.as_str())
            .collect();
        changes.sort_by(|a, b| {
            let qa = a.state == ChangeStateKind::Queued;
            let qb = b.state == ChangeStateKind::Queued;
            match (qa, qb) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.number.cmp(&b.number),
            }
        });
        Ok(changes)
    }

    fn prefetch_merge_bases(
        &self,
        owner: &str,
        name: &str,
        base_oid: &str,
        changes: &[Change],
        indices: &[usize],
    ) -> Vec<(usize, Option<String>)> {
        let res = parallel_map_opt(indices, 8, |&idx| {
            let c = &changes[idx];
            if c.head_oid.is_empty() {
                return None;
            }
            self.dp
                .diff(DiffRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    base: base_oid.to_string(),
                    head: c.head_oid.clone(),
                    git_env: Vec::new(),
                    mode: DiffMode::MergeBaseOnly {},
                })
                .ok()
                .filter(|d| d.has_merge_base && !d.merge_base.is_empty())
                .map(|d| d.merge_base)
        });
        indices.iter().copied().zip(res).collect()
    }

    fn resolve_train_base_tree(&self, owner: &str, name: &str, base_oid: &str) -> CpResult<String> {
        let tree_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("{base_oid}^{{tree}}"),
            git_env: Vec::new(),
        });
        match tree_res {
            Ok(r) if r.found => Ok(r.oid),
            _ => Err(CpError::invalid(format!(
                "cannot resolve base tree for {base_oid}"
            ))),
        }
    }

    fn preview_train_slot(
        &self,
        cfg: &RepoConfig,
        base_oid: &str,
        cur_tree: &str,
        c: &Change,
        tp: &TrustedPolicy,
    ) -> CpResult<TrainSlotPreview> {
        let diff = self.dp.diff(DiffRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            base: base_oid.to_string(),
            head: c.head_oid.clone(),
            git_env: Vec::new(),
            mode: DiffMode::MergeBaseOnly {},
        });
        let diff = match diff {
            Ok(d) if d.has_merge_base && !d.merge_base.is_empty() => d,
            Ok(_) => {
                return Ok(TrainSlotPreview::Blocked {
                    entry: blocked_entry(
                        c,
                        base_oid,
                        "no common merge-base with ".to_string() + &cfg.default_branch,
                    ),
                });
            }
            Err(e) => {
                return Ok(TrainSlotPreview::Blocked {
                    entry: blocked_entry(c, base_oid, e.to_string()),
                });
            }
        };
        let job = MergeTreeJob {
            merge_base: diff.merge_base.clone(),
            tree_a: cur_tree.to_string(),
            tree_b: c.head_oid.clone(),
            resolutions: Vec::new(),
        };
        let batch = self.dp.batch_merge_tree(BatchMergeTreeRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            git_env: Vec::new(),
            jobs: vec![job.clone()],
        });
        let mr = match batch {
            Ok(b) if !b.results.is_empty() && b.results[0].error.is_empty() => b.results[0].clone(),
            Ok(b) => {
                let reason = b
                    .results
                    .first()
                    .map(|r| r.error.clone())
                    .unwrap_or_default();
                return Ok(TrainSlotPreview::Blocked {
                    entry: blocked_entry(c, base_oid, reason),
                });
            }
            Err(e) => {
                return Ok(TrainSlotPreview::Blocked {
                    entry: blocked_entry(c, base_oid, e.to_string()),
                });
            }
        };
        let mr = self.resolve_if_mechanical(&cfg.owner, &cfg.name, &[], &job, mr, tp)?;
        if !mr.clean {
            return Ok(TrainSlotPreview::Blocked {
                entry: conflict_entry(c, base_oid, &mr),
            });
        }
        Ok(TrainSlotPreview::Clean { mr })
    }

    /// Re-run merge-tree with trusted-policy resolutions; the DP rebuilds and
    /// verifies the tree. Undeclared/ambiguous/unverifiable conflicts return
    /// the conflict result with a refusal reason (semantic conflicts block).
    fn resolve_if_mechanical(
        &self,
        owner: &str,
        name: &str,
        git_env: &[String],
        job: &MergeTreeJob,
        mr: MergeTreeResult,
        tp: &TrustedPolicy,
    ) -> CpResult<MergeTreeResult> {
        if mr.clean || !mr.error.is_empty() {
            return Ok(mr);
        }
        let Some(resolutions) = classify_conflicts(tp, &mr.conflict_paths) else {
            return Ok(mr);
        };
        let resp = self.dp.batch_merge_tree(BatchMergeTreeRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            git_env: git_env.to_vec(),
            jobs: vec![MergeTreeJob {
                merge_base: job.merge_base.clone(),
                tree_a: job.tree_a.clone(),
                tree_b: job.tree_b.clone(),
                resolutions,
            }],
        })?;
        let resolved = resp
            .results
            .into_iter()
            .next()
            .ok_or_else(|| CpError::invalid("empty mechanical resolution result"))?;
        if resolved.clean && resolved.error.is_empty() && !resolved.auto_resolved_paths.is_empty() {
            return Ok(resolved);
        }
        // Refusal: the DP result carries the reason and original conflict paths.
        Ok(resolved)
    }

    /// Chain active non-draft changes onto the speculative train tree.
    pub fn simulate_train(&self, owner: &str, name: &str) -> CpResult<TrainReport> {
        let cfg = self.store.get_repo(owner, name)?;
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        })?;
        let mut report = TrainReport {
            repo: cfg.full_name(),
            base_branch: cfg.default_branch.clone(),
            base_oid: base_res.oid.clone(),
            final_tree_oid: String::new(),
            clean_count: 0,
            blocked_count: 0,
            cumulative_hotspots: BTreeMap::new(),
            entries: Vec::new(),
            generated_at: timex::now(),
        };
        if !base_res.found || base_res.oid.is_empty() {
            return Ok(report);
        }
        let tp = self.load_trusted_policy(&cfg, &base_res.oid, &[]);
        let changes = self.train_candidates(owner, name, &cfg)?;
        let repo_key = cfg.full_name();
        let train_key = TrainCacheKey {
            base_oid: base_res.oid.clone(),
            policy_hash: tp.policy_hash.clone(),
            changes: changes
                .iter()
                .map(|c| TrainCacheChange {
                    number: c.number,
                    head_oid: c.head_oid.clone(),
                    state: c.state,
                    draft: c.draft,
                    evicted_head_oid: c.train_evicted_head_oid.clone(),
                    title: c.title.clone(),
                    target_branch: c.target_branch.clone(),
                })
                .collect(),
        };
        if let Some((cached_key, cached_rep)) = self
            .train_cache
            .read()
            .expect("train cache poisoned")
            .get(&repo_key)
            && *cached_key == train_key
        {
            return Ok((**cached_rep).clone());
        }

        // Singleflight per repo + global concurrency cap so N simultaneous
        // `/train` readers never trigger an N× `git merge-tree` fork storm.
        let sf_lock = Self::per_repo_lock(&self.train_locks, &repo_key);
        let _sf = sf_lock.lock().expect("train singleflight poisoned");
        if let Some((cached_key, cached_rep)) = self
            .train_cache
            .read()
            .expect("train cache poisoned")
            .get(&repo_key)
            && *cached_key == train_key
        {
            return Ok((**cached_rep).clone());
        }
        let _permit = self.analysis_gate.acquire();

        let mut cur_tree = self.resolve_train_base_tree(owner, name, &base_res.oid)?;
        let non_draft: Vec<usize> = changes
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (!c.draft).then_some(i))
            .collect();
        let mb_map: HashMap<usize, String> = self
            .prefetch_merge_bases(owner, name, &base_res.oid, &changes, &non_draft)
            .into_iter()
            .filter_map(|(idx, mb)| mb.map(|m| (idx, m)))
            .collect();
        let mut chain_slots: Vec<(usize, String)> = non_draft
            .into_iter()
            .filter_map(|idx| mb_map.get(&idx).map(|mb| (idx, mb.clone())))
            .collect();
        let run_chain = |base_tree: &str, slots: &[(usize, String)]| -> Vec<MergeTreeResult> {
            if slots.is_empty() {
                return Vec::new();
            }
            let steps = slots
                .iter()
                .map(|(idx, mb)| ChainMergeTreeStep {
                    merge_base: mb.clone(),
                    head: changes[*idx].head_oid.clone(),
                })
                .collect();
            match self.dp.chain_merge_tree(ChainMergeTreeRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                git_env: Vec::new(),
                base_tree: base_tree.to_string(),
                steps,
            }) {
                Ok(resp) if resp.results.len() == slots.len() => resp.results,
                Ok(_) => {
                    vec![MergeTreeResult::error("chain_merge_tree count mismatch"); slots.len()]
                }
                Err(e) => vec![MergeTreeResult::error(e.to_string()); slots.len()],
            }
        };
        let mut chain_results = run_chain(&cur_tree, &chain_slots);
        let mut chain_pos: usize = 0;
        let mut pos: i64 = 0;
        for (i, c) in changes.iter().enumerate() {
            if c.draft {
                report
                    .entries
                    .push(skipped_train_entry(c, &base_res.oid, "draft", Vec::new()));
                continue;
            }
            let Some(mb) = mb_map.get(&i) else {
                report.blocked_count += 1;
                report.entries.push(blocked_entry(
                    c,
                    &base_res.oid,
                    "no common merge-base with ".to_string() + &cfg.default_branch,
                ));
                continue;
            };
            let raw_mr = chain_results[chain_pos].clone();
            chain_pos += 1;
            if !raw_mr.error.is_empty() {
                report.blocked_count += 1;
                report
                    .entries
                    .push(blocked_entry(c, &base_res.oid, raw_mr.error));
                continue;
            }
            let mut mr = raw_mr;
            if !mr.clean {
                let job = MergeTreeJob {
                    merge_base: mb.clone(),
                    tree_a: cur_tree.clone(),
                    tree_b: c.head_oid.clone(),
                    resolutions: Vec::new(),
                };
                mr = self.resolve_if_mechanical(&cfg.owner, &cfg.name, &[], &job, mr, &tp)?;
                if !mr.clean {
                    report.blocked_count += 1;
                    report.entries.push(conflict_entry(c, &base_res.oid, &mr));
                    continue;
                }
                // Mechanical resolution advanced `cur_tree`; re-chain only the
                // remaining slots from this resolved tree.
                cur_tree = mr.tree_oid.clone();
                chain_slots = chain_slots.split_off(chain_pos);
                chain_results = run_chain(&cur_tree, &chain_slots);
                chain_pos = 0;
            } else {
                cur_tree = mr.tree_oid.clone();
            }
            let auto_resolved = !mr.auto_resolved_paths.is_empty();
            pos += 1;
            report.clean_count += 1;
            for h in &c.hotspot_hits {
                report
                    .cumulative_hotspots
                    .entry(h.clone())
                    .or_default()
                    .push(c.number);
            }
            report.entries.push(TrainEntry {
                position: pos,
                change_number: c.number,
                change_id: c.change_id.clone(),
                title: c.title.clone(),
                base_oid: base_res.oid.clone(),
                head_oid: c.head_oid.clone(),
                status: TrainEntryStatus::Clean,
                cumulative_tree_oid: cur_tree.clone(),
                speculative_commit_oid: String::new(),
                conflict_paths: Vec::new(),
                mechanical_only: auto_resolved,
                hotspot_hits: c.hotspot_hits.clone(),
                reason: if auto_resolved {
                    format!(
                        "mechanically resolved: {}",
                        mr.auto_resolved_paths.join(", ")
                    )
                } else {
                    String::new()
                },
                auto_resolved_paths: mr.auto_resolved_paths.clone(),
            });
        }
        report.final_tree_oid = cur_tree;
        self.train_cache
            .write()
            .expect("train cache poisoned")
            .insert(repo_key, (train_key, Arc::new(report.clone())));
        Ok(report)
    }

    /// Aggregate merge-train and peer readiness across sorted repositories
    /// matching optional `org` and `allow_repo(owner, name)`. Idle repos skip
    /// `simulate_train` so fleet polling stays O(1) per idle repo.
    pub fn fleet_train_summary(
        &self,
        org: Option<&str>,
        allow_repo: impl Fn(&str, &str) -> bool,
    ) -> FleetTrainSummary {
        let mut summary = FleetTrainSummary {
            org: org.map(str::to_owned),
            total_repos: 0,
            repos_with_open_changes: 0,
            total_open_changes: 0,
            total_clean: 0,
            total_blocked: 0,
            unhealthy_peers: 0,
            diverged_peers: 0,
            repos: Vec::new(),
        };
        for cfg in self.store.list_repos() {
            if org.is_some_and(|o| cfg.owner != o) || !allow_repo(&cfg.owner, &cfg.name) {
                continue;
            }
            let active = self
                .store
                .list_active_changes(&cfg.owner, &cfg.name)
                .unwrap_or_default();
            let open_changes = active.len();
            let active_leases = self
                .store
                .list_leases(&cfg.owner, &cfg.name)
                .map_or(0, |l| l.len());
            let peer = self
                .store
                .get_peer_status(&cfg.owner, &cfg.name)
                .ok()
                .flatten();
            let peer_state = peer
                .as_ref()
                .map_or_else(|| PeerSyncState::Idle {}.kind_str(), |p| p.state.kind_str())
                .to_string();
            let peer_consecutive_failures = peer.as_ref().map_or(0, |p| p.consecutive_failures);
            let repo_key = cfg.full_name();
            let (clean_count, blocked_count, mut base_oid) = if open_changes > 0 {
                match self.simulate_train(&cfg.owner, &cfg.name) {
                    Ok(rep) => (
                        rep.clean_count.max(0) as usize,
                        rep.blocked_count.max(0) as usize,
                        rep.base_oid,
                    ),
                    Err(_) => (0, 0, String::new()),
                }
            } else {
                let oid = self
                    .dp
                    .resolve_ref(ResolveRefRequest {
                        owner: cfg.owner.clone(),
                        name: cfg.name.clone(),
                        rev: format!("refs/heads/{}", cfg.default_branch),
                        git_env: Vec::new(),
                    })
                    .ok()
                    .filter(|r| r.found && !r.oid.is_empty())
                    .map(|r| r.oid)
                    .unwrap_or_default();
                (0, 0, oid)
            };
            if base_oid.is_empty() {
                base_oid = self
                    .train_cache
                    .read()
                    .expect("train cache poisoned")
                    .get(&repo_key)
                    .map(|(_, rep)| rep.base_oid.clone())
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        peer.as_ref()
                            .map(|p| p.local_oid.clone())
                            .filter(|s| !s.is_empty())
                    })
                    .or_else(|| {
                        active
                            .first()
                            .map(|c| c.base_oid.clone())
                            .filter(|s| !s.is_empty())
                    })
                    .unwrap_or_default();
            }
            summary.total_repos += 1;
            if open_changes > 0 {
                summary.repos_with_open_changes += 1;
            }
            summary.total_open_changes += open_changes;
            summary.total_clean += clean_count;
            summary.total_blocked += blocked_count;
            let is_diverged = peer_state == "diverged";
            if is_diverged {
                summary.diverged_peers += 1;
            }
            if peer_consecutive_failures > 0 || is_diverged || peer_state == "failed" {
                summary.unhealthy_peers += 1;
            }
            summary.repos.push(FleetRepoTrainRow {
                repo: repo_key,
                mode: cfg.mode.as_str().to_string(),
                default_branch: cfg.default_branch,
                base_oid,
                open_changes,
                clean_count,
                blocked_count,
                active_leases,
                peer_state,
                peer_consecutive_failures,
            });
        }
        summary
    }

    fn select_batch_candidates(
        &self,
        owner: &str,
        name: &str,
        cfg: &RepoConfig,
        base_oid: &str,
        requested: &[i64],
    ) -> CpResult<(Vec<Change>, Vec<TrainEntry>)> {
        if requested.len() > 64 {
            return Err(CpError::invalid(
                "train batch accepts at most 64 requested change numbers",
            ));
        }
        let mut selected = Vec::new();
        let mut excluded = Vec::new();
        if requested.is_empty() {
            for c in self.train_candidates(owner, name, cfg)? {
                if c.draft {
                    excluded.push(skipped_train_entry(&c, base_oid, "draft", Vec::new()));
                } else if !c.train_evicted_head_oid.is_empty()
                    && c.train_evicted_head_oid == c.head_oid
                {
                    excluded.push(skipped_train_entry(
                        &c,
                        base_oid,
                        "evicted head waiting for new push",
                        Vec::new(),
                    ));
                } else {
                    selected.push(c);
                }
            }
            return Ok((selected, excluded));
        }
        let mut seen = HashSet::new();
        for &num in requested {
            if !seen.insert(num) {
                continue;
            }
            match self.store.get_change(owner, name, num) {
                Ok(c) if matches!(c.state, ChangeStateKind::Open | ChangeStateKind::Queued) => {
                    if c.draft {
                        excluded.push(skipped_train_entry(&c, base_oid, "draft", Vec::new()));
                    } else if change_target_branch(&c, cfg) != cfg.default_branch.as_str() {
                        excluded.push(skipped_train_entry(
                            &c,
                            base_oid,
                            "different target branch",
                            Vec::new(),
                        ));
                    } else {
                        selected.push(c);
                    }
                }
                Ok(c) => excluded.push(skipped_train_entry(
                    &c,
                    base_oid,
                    "change is not open or queued",
                    Vec::new(),
                )),
                Err(_) => excluded.push(TrainEntry {
                    position: 0,
                    change_number: num,
                    change_id: String::new(),
                    title: String::new(),
                    base_oid: base_oid.to_string(),
                    head_oid: String::new(),
                    status: TrainEntryStatus::Blocked,
                    cumulative_tree_oid: String::new(),
                    speculative_commit_oid: String::new(),
                    conflict_paths: Vec::new(),
                    mechanical_only: false,
                    auto_resolved_paths: Vec::new(),
                    hotspot_hits: Vec::new(),
                    reason: "change not found".to_string(),
                }),
            }
        }
        Ok((selected, excluded))
    }

    fn evaluate_main_drift(
        &self,
        owner: &str,
        name: &str,
        previous_base_oid: &str,
        base_oid: &str,
        touched_set: &std::collections::BTreeSet<String>,
        touched_incomplete: Option<&str>,
    ) -> Option<graft_core::model::MainDriftVerdict> {
        let prev = previous_base_oid.trim();
        if prev.is_empty() {
            return None;
        }
        if prev.len() != 40 || prev == ZERO_OID || !prev.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(main_drift_verdict_from(
                false,
                true,
                false,
                false,
                Vec::new(),
                "previous_base_oid must be a non-zero 40-hex commit OID",
            ));
        }
        if prev == base_oid {
            return Some(main_drift_verdict_from(
                true,
                false,
                true,
                touched_incomplete.is_none(),
                Vec::new(),
                "",
            ));
        }
        if let Some(reason) = touched_incomplete {
            return Some(main_drift_verdict_from(
                false,
                false,
                true,
                false,
                Vec::new(),
                &format!("incomplete touched paths for batch: {reason}"),
            ));
        }
        match self.dp.diff(DiffRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            base: prev.to_string(),
            head: base_oid.to_string(),
            git_env: Vec::new(),
            mode: graft_core::wire::DiffMode::RequireMergeBase {},
        }) {
            Ok(diff) if diff.has_merge_base && diff.merge_base == prev => {
                let overlap: Vec<String> = diff
                    .all
                    .into_iter()
                    .filter(|p| touched_set.contains(p))
                    .collect();
                Some(main_drift_verdict_from(
                    false, false, true, true, overlap, "",
                ))
            }
            Ok(diff) if diff.has_merge_base => Some(main_drift_verdict_from(
                false,
                false,
                false,
                true,
                Vec::new(),
                "previous_base_oid is not an ancestor of current base (non-fast-forward or rewound main)",
            )),
            Ok(_) => Some(main_drift_verdict_from(
                false,
                false,
                false,
                true,
                Vec::new(),
                "previous_base_oid has no common merge-base with current base",
            )),
            Err(e) => Some(main_drift_verdict_from(
                false,
                false,
                false,
                false,
                Vec::new(),
                &e.to_string(),
            )),
        }
    }

    fn train_plan_input_fingerprint(
        default_branch: &str,
        selected: &[Change],
        excluded: &[TrainEntry],
    ) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};
        let mut h = Sha256::new();
        let feed = |h: &mut Sha256, s: &str| {
            h.update((s.len() as u64).to_le_bytes());
            h.update(s.as_bytes());
        };
        let feed_all = |h: &mut Sha256, xs: &[String]| {
            h.update((xs.len() as u64).to_le_bytes());
            for s in xs {
                feed(h, s);
            }
        };
        feed(&mut h, default_branch);
        h.update((selected.len() as u64).to_le_bytes());
        for c in selected {
            h.update(c.number.to_le_bytes());
            feed(&mut h, &c.change_id);
            feed(&mut h, &c.head_oid);
            feed(&mut h, &c.title);
            feed_all(&mut h, &c.touched_paths);
            feed_all(&mut h, &c.hotspot_hits);
        }
        h.update((excluded.len() as u64).to_le_bytes());
        for e in excluded {
            h.update(e.change_number.to_le_bytes());
            feed(&mut h, &e.change_id);
            feed(&mut h, &e.head_oid);
            feed(&mut h, &e.title);
            feed(&mut h, &e.reason);
            feed_all(&mut h, &e.hotspot_hits);
        }
        h.finalize().into()
    }

    fn materialize_batch_plan(
        &self,
        owner: &str,
        name: &str,
        plan: &mut graft_core::model::TrainBatchPlan,
        author: &str,
    ) -> CpResult<()> {
        let mutation_lock = self.repo_mutation_lock(owner, name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.materialize_batch_plan_locked(owner, name, plan, author)
    }

    fn materialize_batch_plan_locked(
        &self,
        owner: &str,
        name: &str,
        plan: &mut graft_core::model::TrainBatchPlan,
        author: &str,
    ) -> CpResult<()> {
        if plan.included.is_empty() || plan.batch_digest.is_empty() {
            return Ok(());
        }
        let speculative_ref = format!("refs/graft/train/batch/{}", &plan.batch_digest[..12]);
        let existing_oid = self
            .dp
            .resolve_ref(ResolveRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: speculative_ref.clone(),
                git_env: Vec::new(),
            })
            .ok()
            .filter(|r| r.found && !r.oid.is_empty())
            .map(|r| r.oid);
        if let Some(ref cur_oid) = existing_oid
            && let Ok(ci) = self.dp.commit_info(CommitInfoRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: cur_oid.clone(),
                git_env: Vec::new(),
            })
            && ci.parents.len() == 1
            && ci.parents[0] == plan.base_oid
            && ci.author_name == author
            && ci.body.contains(&plan.batch_digest)
            && self
                .resolve_train_base_tree(owner, name, cur_oid)
                .ok()
                .as_deref()
                == Some(plan.final_tree_oid.as_str())
        {
            plan.speculative_commit_oid = cur_oid.clone();
            plan.speculative_ref = speculative_ref;
            return Ok(());
        }
        let nums: Vec<String> = plan
            .included
            .iter()
            .map(|e| {
                format!(
                    "#{} ({})",
                    e.change_number,
                    &e.head_oid[..e.head_oid.len().min(12)]
                )
            })
            .collect();
        let message = format!(
            "graft speculative train batch ({} changes)\n\nChanges: {}\nGraft-Batch-Digest: {}\n",
            plan.included.len(),
            nums.join(", "),
            plan.batch_digest
        );
        let committed = self.dp.commit_tree(CommitTreeRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            tree_oid: plan.final_tree_oid.clone(),
            parent_oid: plan.base_oid.clone(),
            author_name: author.to_string(),
            author_email: format!("{author}@nwverse.local"),
            message,
            git_env: Vec::new(),
        })?;
        let old = existing_oid.unwrap_or_else(|| ZERO_OID.to_string());
        self.run_fenced_epoch(owner, name, |epoch| {
            self.dp.update_ref(UpdateRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                r#ref: speculative_ref.clone(),
                new_oid: committed.commit_oid.clone(),
                expected_old_oid: old.clone(),
                fencing_epoch: epoch,
            })
        })?;
        plan.speculative_commit_oid = committed.commit_oid;
        plan.speculative_ref = speculative_ref;
        Ok(())
    }

    fn plan_train_batch_from_snapshot(
        &self,
        snap: &TrainBatchSnapshot<'_>,
        selected: &[Change],
        mut excluded: Vec<TrainEntry>,
        max_batch: usize,
        previous_base_oid: &str,
    ) -> CpResult<graft_core::model::TrainBatchPlan> {
        use graft_core::model::TrainBatchPlan;
        use sha2::{Digest as _, Sha256};

        let cfg = snap.cfg;
        let base_oid = snap.base_oid;
        let tp = snap.tp;
        let shared_mb = snap.shared_mb;
        let owner = cfg.owner.as_str();
        let name = cfg.name.as_str();
        let cache_key = TrainPlanCacheKey {
            repo: cfg.full_name(),
            base_oid: base_oid.to_string(),
            policy_hash: tp.policy_hash.clone(),
            max_batch,
            previous_base_oid: previous_base_oid.trim().to_string(),
            input_fingerprint: Self::train_plan_input_fingerprint(
                &cfg.default_branch,
                selected,
                &excluded,
            ),
        };
        if let Some(cached) = self
            .train_plan_cache
            .read()
            .expect("train plan cache poisoned")
            .get(&cache_key)
        {
            let mut hit = (**cached).clone();
            hit.generated_at = timex::now();
            return Ok(hit);
        }

        let _permit = self.analysis_gate.acquire();
        let mut cur_tree = self.resolve_train_base_tree(owner, name, base_oid)?;
        let mb_map: HashMap<usize, String> = if let Some(prefetched) = shared_mb {
            selected
                .iter()
                .enumerate()
                .filter_map(|(i, c)| prefetched.get(&c.number).map(|m| (i, m.clone())))
                .collect()
        } else {
            let all_idx: Vec<usize> = (0..selected.len()).collect();
            self.prefetch_merge_bases(owner, name, base_oid, selected, &all_idx)
                .into_iter()
                .filter_map(|(i, mb)| mb.map(|m| (i, m)))
                .collect()
        };
        let mut chain_slots: Vec<(usize, String)> = (0..selected.len())
            .filter_map(|i| mb_map.get(&i).map(|mb| (i, mb.clone())))
            .collect();
        let run_chain = |base_tree: &str, slots: &[(usize, String)]| -> Vec<MergeTreeResult> {
            if slots.is_empty() {
                return Vec::new();
            }
            let steps = slots
                .iter()
                .map(|(i, mb)| ChainMergeTreeStep {
                    merge_base: mb.clone(),
                    head: selected[*i].head_oid.clone(),
                })
                .collect();
            match self.dp.chain_merge_tree(ChainMergeTreeRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                git_env: Vec::new(),
                base_tree: base_tree.to_string(),
                steps,
            }) {
                Ok(resp) if resp.results.len() == slots.len() => resp.results,
                Ok(_) => {
                    vec![MergeTreeResult::error("chain_merge_tree count mismatch"); slots.len()]
                }
                Err(e) => vec![MergeTreeResult::error(e.to_string()); slots.len()],
            }
        };
        let mut chain_results = run_chain(&cur_tree, &chain_slots);
        let mut chain_pos = 0usize;
        let mut included = Vec::new();
        let mut touched_set = std::collections::BTreeSet::new();
        let mut need_touched: Vec<(i64, String, String)> = Vec::new();

        for (i, c) in selected.iter().enumerate() {
            if included.len() >= max_batch {
                excluded.push(skipped_train_entry(
                    c,
                    base_oid,
                    "batch limit reached",
                    c.hotspot_hits.clone(),
                ));
                continue;
            }
            let Some(mb) = mb_map.get(&i) else {
                excluded.push(blocked_entry(
                    c,
                    base_oid,
                    "no common merge-base with ".to_string() + &cfg.default_branch,
                ));
                continue;
            };
            let mut mr = chain_results[chain_pos].clone();
            chain_pos += 1;
            if !mr.error.is_empty() {
                excluded.push(blocked_entry(c, base_oid, mr.error));
                continue;
            }
            if !mr.clean {
                let job = MergeTreeJob {
                    merge_base: mb.clone(),
                    tree_a: cur_tree.clone(),
                    tree_b: c.head_oid.clone(),
                    resolutions: Vec::new(),
                };
                mr = self.resolve_if_mechanical(&cfg.owner, &cfg.name, &[], &job, mr, tp)?;
                if !mr.clean {
                    excluded.push(conflict_entry(c, base_oid, &mr));
                    continue;
                }
                cur_tree = mr.tree_oid.clone();
                chain_slots = chain_slots.split_off(chain_pos);
                chain_results = run_chain(&cur_tree, &chain_slots);
                chain_pos = 0;
            } else {
                cur_tree = mr.tree_oid.clone();
            }
            if !c.touched_paths.is_empty() {
                touched_set.extend(c.touched_paths.iter().cloned());
            } else {
                need_touched.push((c.number, mb.clone(), c.head_oid.clone()));
            }
            touched_set.extend(mr.auto_resolved_paths.iter().cloned());
            let auto_resolved = !mr.auto_resolved_paths.is_empty();
            included.push(TrainEntry {
                position: (included.len() + 1) as i64,
                change_number: c.number,
                change_id: c.change_id.clone(),
                title: c.title.clone(),
                base_oid: base_oid.to_string(),
                head_oid: c.head_oid.clone(),
                status: TrainEntryStatus::Clean,
                cumulative_tree_oid: cur_tree.clone(),
                speculative_commit_oid: String::new(),
                conflict_paths: Vec::new(),
                mechanical_only: auto_resolved,
                auto_resolved_paths: mr.auto_resolved_paths,
                hotspot_hits: c.hotspot_hits.clone(),
                reason: String::new(),
            });
        }

        let mut touched_incomplete: Option<String> = None;
        if !need_touched.is_empty() {
            let diffs = parallel_map_opt(&need_touched, 8, |(_, mb, head)| {
                self.dp
                    .diff(DiffRequest {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        base: mb.clone(),
                        head: head.clone(),
                        git_env: Vec::new(),
                        mode: graft_core::wire::DiffMode::FallbackTwoDot {},
                    })
                    .ok()
                    .filter(|d| d.has_merge_base && d.merge_base == *mb)
                    .map(|d| d.all)
            });
            for ((num, _, _), paths) in need_touched.into_iter().zip(diffs) {
                match paths {
                    Some(ps) => touched_set.extend(ps),
                    None => {
                        if touched_incomplete.is_none() {
                            touched_incomplete = Some(format!("diff unavailable for #{num}"));
                        }
                    }
                }
            }
        }

        let batch_digest = if included.is_empty() {
            String::new()
        } else {
            let mut h = Sha256::new();
            h.update(b"graft-train-batch-v2\n");
            h.update(cfg.full_name().as_bytes());
            h.update(b"\n");
            h.update(cfg.default_branch.as_bytes());
            h.update(b"\n");
            h.update(base_oid.as_bytes());
            h.update(b"\n");
            h.update(tp.policy_hash.as_bytes());
            h.update(b"\n");
            h.update(cur_tree.as_bytes());
            h.update(b"\n");
            for e in &included {
                h.update(format!("{}:{}\n", e.change_number, e.head_oid).as_bytes());
            }
            graft_core::text::hex_encode(&h.finalize())
        };

        let drift_verdict = self.evaluate_main_drift(
            owner,
            name,
            previous_base_oid,
            base_oid,
            &touched_set,
            touched_incomplete.as_deref(),
        );
        let plan = TrainBatchPlan {
            repo: cfg.full_name(),
            base_branch: cfg.default_branch.clone(),
            base_oid: base_oid.to_string(),
            policy_hash: tp.policy_hash.clone(),
            final_tree_oid: cur_tree,
            batch_digest,
            speculative_commit_oid: String::new(),
            speculative_ref: String::new(),
            included,
            excluded,
            touched_paths: touched_set.into_iter().collect(),
            drift_verdict,
            generated_at: timex::now(),
        };
        let cacheable_drift = !matches!(
            plan.drift_verdict,
            Some(graft_core::model::MainDriftVerdict::Unverifiable { .. })
        );
        if touched_incomplete.is_none() && cacheable_drift {
            let mut cache = self
                .train_plan_cache
                .write()
                .expect("train plan cache poisoned");
            if cache.len() >= TRAIN_PLAN_CACHE_MAX_ENTRIES {
                cache.clear();
            }
            cache.insert(cache_key, Arc::new(plan.clone()));
        }
        Ok(plan)
    }

    /// Compute a targeted speculative batch plan over caller-selected eligible
    /// changes (e.g. `ma-review`-approved PRs), with deterministic `batch_digest`
    /// provenance binding, optional combined commit materialization under
    /// `refs/graft/train/batch/<digest12>`, and optional advisory path-disjoint
    /// `main` drift inspection.
    pub fn plan_train_batch(
        &self,
        owner: &str,
        name: &str,
        req: &graft_core::model::TrainBatchRequest,
        author: &str,
    ) -> CpResult<graft_core::model::TrainBatchPlan> {
        let cfg = self.store.get_repo(owner, name)?;
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        })?;
        let base_oid = if base_res.found {
            base_res.oid
        } else {
            String::new()
        };
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);
        let mut plan = self.plan_train_batch_core(&cfg, &base_oid, &tp, req)?;
        if req.materialize {
            self.materialize_batch_plan(owner, name, &mut plan, author)?;
        }
        Ok(plan)
    }

    fn plan_train_batch_core(
        &self,
        cfg: &RepoConfig,
        base_oid: &str,
        tp: &TrustedPolicy,
        req: &graft_core::model::TrainBatchRequest,
    ) -> CpResult<graft_core::model::TrainBatchPlan> {
        use graft_core::model::TrainBatchPlan;

        let max_batch = if req.max_batch == 0 {
            16
        } else {
            req.max_batch.min(64)
        };
        if base_oid.is_empty() {
            return Ok(TrainBatchPlan {
                repo: cfg.full_name(),
                base_branch: cfg.default_branch.clone(),
                base_oid: base_oid.to_string(),
                policy_hash: tp.policy_hash.clone(),
                final_tree_oid: String::new(),
                batch_digest: String::new(),
                speculative_commit_oid: String::new(),
                speculative_ref: String::new(),
                included: Vec::new(),
                excluded: Vec::new(),
                touched_paths: Vec::new(),
                drift_verdict: None,
                generated_at: timex::now(),
            });
        }
        let (selected, excluded) =
            self.select_batch_candidates(&cfg.owner, &cfg.name, cfg, base_oid, &req.changes)?;
        let snap = TrainBatchSnapshot {
            cfg,
            base_oid,
            tp,
            shared_mb: None,
        };
        self.plan_train_batch_from_snapshot(
            &snap,
            &selected,
            excluded,
            max_batch,
            &req.previous_base_oid,
        )
    }

    /// Atomically land a verified speculative train batch (`CAP-19`): recompute
    /// the live batch plan over `req.changes`, fail closed on `batch_digest` or
    /// exact `(speculative_commit_oid, base_oid, policy_hash)` attestation
    /// mismatch, then advance the default branch once via `FencingEpoch` CAS.
    pub fn execute_train_batch(
        &self,
        owner: &str,
        name: &str,
        req: &graft_core::model::TrainBatchExecuteRequest,
        actor: &str,
    ) -> CpResult<graft_core::model::TrainBatchExecuteReport> {
        let mutation_lock = self.repo_mutation_lock(owner, name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = self.store.get_repo(owner, name)?;
        if cairn_batch_execute_verdict(
            cfg.mode,
            true,
            true,
            true,
            GraftReconcileGatesAttestationDecision::Pass,
            true,
        ) != GraftReconcileGatesBatchExecuteVerdict::ExecuteAtomic
        {
            return Err(CpError::invalid(format!(
                "repository {} is in {} mode; batch train execute requires mode=primary",
                cfg.full_name(),
                cfg.mode.as_str()
            )));
        }
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        })?;
        if !base_res.found || base_res.oid.trim().is_empty() {
            return Err(CpError::invalid(format!(
                "default branch {} of {}/{} does not resolve",
                cfg.default_branch, cfg.owner, cfg.name
            )));
        }
        let base_oid = base_res.oid;
        let pinned_base = req.base_oid.trim();
        let base_matches = pinned_base.is_empty() || pinned_base == base_oid;
        if cairn_batch_execute_verdict(
            cfg.mode,
            base_matches,
            true,
            true,
            GraftReconcileGatesAttestationDecision::Pass,
            true,
        ) != GraftReconcileGatesBatchExecuteVerdict::ExecuteAtomic
        {
            return Err(CpError::conflict(format!(
                "base_oid mismatch for {}/{}: supplied {pinned_base} but live {} is {base_oid}",
                cfg.owner, cfg.name, cfg.default_branch
            )));
        }
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);
        let plan_req = graft_core::model::TrainBatchRequest {
            changes: req.changes.clone(),
            max_batch: 0,
            materialize: false,
            previous_base_oid: String::new(),
        };
        let mut plan = self.plan_train_batch_core(&cfg, &base_oid, &tp, &plan_req)?;
        let supplied_digest = req.batch_digest.trim();
        let digest_matches = !plan.batch_digest.is_empty() && plan.batch_digest == supplied_digest;
        if cairn_batch_execute_verdict(
            cfg.mode,
            base_matches,
            digest_matches,
            true,
            GraftReconcileGatesAttestationDecision::Pass,
            true,
        ) != GraftReconcileGatesBatchExecuteVerdict::ExecuteAtomic
        {
            return Err(CpError::conflict(format!(
                "batch_digest mismatch for {}/{}: supplied {supplied_digest:?} but live batch digest is {:?}",
                cfg.owner, cfg.name, plan.batch_digest
            )));
        }
        self.materialize_batch_plan_locked(owner, name, &mut plan, actor)?;
        let speculative_commit_oid = plan.speculative_commit_oid.clone();
        let has_spec_commit = !plan.included.is_empty() && !speculative_commit_oid.is_empty();
        let (exact, att_decision) = if has_spec_commit {
            let exact = self.store.latest_attestations_exact(
                owner,
                name,
                &speculative_commit_oid,
                &base_oid,
                &plan.policy_hash,
            )?;
            let decision = attestation_gate_decision(&tp.required_checks, &exact);
            (exact, decision)
        } else {
            (Vec::new(), GraftReconcileGatesAttestationDecision::Hold)
        };
        let included = plan.included.clone();
        let mut prev_changes: Vec<Change> = Vec::with_capacity(included.len());
        let mut stale_change: Option<i64> = None;
        if has_spec_commit && att_decision == GraftReconcileGatesAttestationDecision::Pass {
            for e in &included {
                let latest = self.store.get_change(owner, name, e.change_number)?;
                if !matches!(
                    latest.state,
                    ChangeStateKind::Open | ChangeStateKind::Queued
                ) || latest.head_oid != e.head_oid
                {
                    stale_change = Some(e.change_number);
                    break;
                }
                prev_changes.push(latest);
            }
        }
        let changes_fresh = stale_change.is_none();
        match cairn_batch_execute_verdict(
            cfg.mode,
            base_matches,
            digest_matches,
            has_spec_commit,
            att_decision,
            changes_fresh,
        ) {
            GraftReconcileGatesBatchExecuteVerdict::ExecuteAtomic => {}
            GraftReconcileGatesBatchExecuteVerdict::RejectNonPrimary => {
                return Err(CpError::invalid(format!(
                    "repository {} is in {} mode; batch train execute requires mode=primary",
                    cfg.full_name(),
                    cfg.mode.as_str()
                )));
            }
            GraftReconcileGatesBatchExecuteVerdict::RejectBaseDrift => {
                return Err(CpError::conflict(format!(
                    "base_oid mismatch for {}/{}: supplied {pinned_base} but live {} is {base_oid}",
                    cfg.owner, cfg.name, cfg.default_branch
                )));
            }
            GraftReconcileGatesBatchExecuteVerdict::RejectDigestMismatch => {
                return Err(CpError::conflict(format!(
                    "batch_digest mismatch for {}/{}: supplied {supplied_digest:?} but live batch digest is {:?}",
                    cfg.owner, cfg.name, plan.batch_digest
                )));
            }
            GraftReconcileGatesBatchExecuteVerdict::RejectUnmaterialized => {
                return Err(CpError::conflict(format!(
                    "batch for {}/{} has no materialized speculative commit",
                    cfg.owner, cfg.name
                )));
            }
            GraftReconcileGatesBatchExecuteVerdict::RejectAttestationIncomplete => {
                let detail = match evaluate_required_gate(&tp.required_checks, &exact) {
                    RequiredGate::Passed {} => "no passing attestation".to_string(),
                    RequiredGate::Failed { missing, failed } => {
                        let mut parts = Vec::new();
                        if !missing.is_empty() {
                            parts.push(format!("missing=[{}]", missing.join(",")));
                        }
                        if !failed.is_empty() {
                            let names = failed
                                .iter()
                                .map(|f| f.check.clone())
                                .collect::<Vec<_>>()
                                .join(",");
                            parts.push(format!("failed=[{names}]"));
                        }
                        parts.join("; ")
                    }
                };
                return Err(CpError::conflict(format!(
                    "batch attestations incomplete for {}/{} speculative commit {}: {detail}; required_checks=[{}] expected=(base_oid={base_oid},head_oid={speculative_commit_oid},policy_hash={})",
                    cfg.owner,
                    cfg.name,
                    speculative_commit_oid,
                    tp.required_checks.join(","),
                    plan.policy_hash
                )));
            }
            GraftReconcileGatesBatchExecuteVerdict::RejectConcurrentChange => {
                return Err(CpError::conflict(format!(
                    "batch change #{} changed concurrently; re-plan and re-attest",
                    stale_change.unwrap_or(0)
                )));
            }
        }
        let branch_ref = format!("refs/heads/{}", cfg.default_branch);
        self.run_fenced_epoch(owner, name, |epoch| {
            self.dp.update_ref(UpdateRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                r#ref: branch_ref.clone(),
                new_oid: speculative_commit_oid.clone(),
                expected_old_oid: base_oid.clone(),
                fencing_epoch: epoch,
            })
        })?;
        let mut saved_changes: Vec<(Change, Change)> = Vec::with_capacity(included.len());
        let mut guard_missed = false;
        for (idx, e) in included.iter().enumerate() {
            let prev = prev_changes[idx].clone();
            let snapshot_head = e.head_oid.clone();
            let merged_oid = speculative_commit_oid.clone();
            let base_for_change = base_oid.clone();
            match self.store.update_change_if(
                owner,
                name,
                e.change_number,
                |latest| {
                    matches!(
                        latest.state,
                        ChangeStateKind::Open | ChangeStateKind::Queued
                    ) && latest.head_oid == snapshot_head
                },
                |c| {
                    c.state = ChangeStateKind::Merged;
                    c.base_oid = base_for_change.clone();
                    c.merged_commit_oid = merged_oid.clone();
                    c.train_position = 0;
                    c.speculative_tree_oid.clear();
                    c.speculative_commit_oid.clear();
                    c.updated_at = timex::now();
                },
            ) {
                Ok(Some(saved)) => saved_changes.push((prev, saved)),
                _ => {
                    guard_missed = true;
                    break;
                }
            }
        }
        let (ref_reverted, ref_at_base) = if guard_missed {
            let revert = self.run_fenced_epoch(owner, name, |epoch| {
                self.dp.update_ref(UpdateRefRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    r#ref: branch_ref.clone(),
                    new_oid: base_oid.clone(),
                    expected_old_oid: speculative_commit_oid.clone(),
                    fencing_epoch: epoch,
                })
            });
            let reverted = revert.is_ok();
            let at_base = if reverted {
                true
            } else {
                self.dp
                    .resolve_ref(ResolveRefRequest {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        rev: branch_ref.clone(),
                        git_env: Vec::new(),
                    })
                    .map(|r| r.found && r.oid == base_oid)
                    .unwrap_or(false)
            };
            (reverted, at_base)
        } else {
            (false, false)
        };
        match cairn_batch_saga_outcome(guard_missed, ref_reverted, ref_at_base) {
            GraftReconcileGatesSagaOutcome::CommitOk => {}
            GraftReconcileGatesSagaOutcome::RollbackChanges => {
                for (prev, saved) in saved_changes.iter().rev() {
                    let _ = self.store.update_change_if(
                        owner,
                        name,
                        saved.number,
                        |latest| {
                            latest.state == ChangeStateKind::Merged
                                && latest.merged_commit_oid == saved.merged_commit_oid
                        },
                        |c| *c = prev.clone(),
                    );
                }
                return Err(CpError::Storage(format!(
                    "batch landing compensation for {owner}/{name}: branch {} reverted=true",
                    cfg.default_branch
                )));
            }
            GraftReconcileGatesSagaOutcome::HaltBranchStillMoved => {
                timex::log_line(format!(
                    "ReconcileRequired: batch landing compensation for {owner}/{name} halted because branch {} could not be confirmed at base {}",
                    cfg.default_branch,
                    short_oid(&base_oid)
                ));
                return Err(CpError::Storage(format!(
                    "batch landing compensation for {owner}/{name}: branch {} reverted=false (ReconcileRequired)",
                    cfg.default_branch
                )));
            }
        }
        let mut released_leases = 0usize;
        let mut landed_changes: Vec<i64> = Vec::with_capacity(saved_changes.len());
        for (_, saved) in &saved_changes {
            match self.store.auto_release_for_change(owner, name, saved) {
                Ok(leases) => released_leases += leases.len(),
                Err(e) => timex::log_line(format!(
                    "train batch auto_release {owner}/{name} #{} failed: {e}",
                    saved.number
                )),
            }
            landed_changes.push(saved.number);
            self.count_metric(owner, name, |m| m.lands_ok += 1);
        }
        let key = format!("{owner}/{name}");
        self.store.emit(
            &key,
            "train.batch_landed",
            serde_json::json!({
                "changes": &landed_changes,
                "commit": &speculative_commit_oid,
                "base_oid": &base_oid,
                "batch_digest": &plan.batch_digest,
                "actor": actor,
            }),
        );
        self.recompute_open_mergeability(&cfg, &cfg.default_branch, &speculative_commit_oid);
        self.queue_peer_push(&cfg, &speculative_commit_oid);
        Ok(graft_core::model::TrainBatchExecuteReport {
            repo: cfg.full_name(),
            base_oid,
            new_base_oid: speculative_commit_oid.clone(),
            batch_digest: plan.batch_digest,
            speculative_commit_oid,
            landed_changes,
            released_leases,
        })
    }

    /// Zero-checkout bare-ODB full-tree or delta content scan backed by the
    /// Data Plane's content-addressed `(blob_oid, rules_digest)` verdict cache.
    /// Policy is loaded strictly from the repository's trusted default branch.
    pub fn scan_tree(
        &self,
        owner: &str,
        name: &str,
        req: &TreeScanRequest,
        show_all: bool,
    ) -> CpResult<TreeScanReport> {
        let cfg = self.store.get_repo(owner, name)?;
        let head_target = repo_head_target(self, &cfg);
        let check_rev = |r: &str| -> CpResult<()> {
            let t = r.trim();
            graft_core::model::validate_git_revision(t).map_err(CpError::invalid)?;
            let train = t
                .strip_prefix("refs/graft/train/")
                .is_some_and(graft_core::model::valid_branch_name);
            if !show_all
                && !train
                && is_hidden_revision_with_head(t, &cfg.hide_ref_prefixes, head_target.as_deref())
            {
                return Err(CpError::not_found(format!("revision {t} not found")));
            }
            Ok(())
        };
        let is_full = match &req.scope {
            TreeScanScope::FullTree { rev } => {
                check_rev(rev)?;
                true
            }
            TreeScanScope::Delta { base, head } => {
                check_rev(base)?;
                check_rev(head)?;
                false
            }
        };
        let _permit = self
            .scan_gate
            .acquire_timeout(SCAN_GATE_WAIT)
            .ok_or_else(|| CpError::NodeUnavailable("too many concurrent scans".into()))?;
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.into(),
            name: name.into(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        })?;
        let base_oid = if base_res.found {
            base_res.oid
        } else {
            String::new()
        };
        let tp = self.load_trusted_policy_strict(&cfg, &base_oid)?;
        let (mut dp_req, mut max_scan_bytes) = (req.clone(), tp.max_scan_bytes);
        dp_req.max_blob_bytes = if req.max_blob_bytes == 0 {
            tp.max_blob_bytes
        } else {
            req.max_blob_bytes.min(tp.max_blob_bytes)
        };
        if is_full && max_scan_bytes == graft_core::model::DEFAULT_MAX_SCAN_BYTES {
            max_scan_bytes = 1536 << 20;
        }
        let mut rep = self.dp.scan_tree(ScanTreeRequest {
            owner: owner.into(),
            name: name.into(),
            req: dp_req,
            privacy_literals: tp.privacy_literals,
            custom_rules: tp.custom_rules,
            scan_exclude_globs: tp.scan_exclude_globs,
            max_scan_bytes,
        })?;
        rep.repo = cfg.full_name();
        rep.policy_base_oid = base_oid;
        rep.policy_hash = tp.policy_hash;
        Ok(rep)
    }

    /// Split a semantically failing speculative batch (`len >= 2`) into two
    /// ready-to-verify halves (`O(log2 N)` culprit isolation) evaluated against
    /// a single atomic `base_oid` + change snapshot.
    pub fn bisect_train_batch(
        &self,
        owner: &str,
        name: &str,
        changes: &[i64],
        materialize: bool,
        author: &str,
    ) -> CpResult<graft_core::model::TrainBisectPlan> {
        if changes.len() > 64 {
            return Err(CpError::invalid(
                "train bisect accepts at most 64 change numbers",
            ));
        }
        let mut dedup = Vec::with_capacity(changes.len());
        let mut seen = HashSet::new();
        for &n in changes {
            if seen.insert(n) {
                dedup.push(n);
            }
        }
        if dedup.len() < 2 {
            return Err(CpError::invalid(
                "train bisect requires at least 2 distinct change numbers",
            ));
        }
        let cfg = self.store.get_repo(owner, name)?;
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        })?;
        let base_oid = if base_res.found {
            base_res.oid
        } else {
            return Err(CpError::invalid("default branch ref not found"));
        };
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);
        let split_index = dedup.len() / 2;
        let (left_sel, left_exc) =
            self.select_batch_candidates(owner, name, &cfg, &base_oid, &dedup[..split_index])?;
        let (right_sel, right_exc) =
            self.select_batch_candidates(owner, name, &cfg, &base_oid, &dedup[split_index..])?;
        let combined: Vec<Change> = left_sel.iter().chain(right_sel.iter()).cloned().collect();
        let all_idx: Vec<usize> = (0..combined.len()).collect();
        let shared_mb: HashMap<i64, String> = self
            .prefetch_merge_bases(owner, name, &base_oid, &combined, &all_idx)
            .into_iter()
            .filter_map(|(i, mb)| mb.map(|m| (combined[i].number, m)))
            .collect();
        let snap = TrainBatchSnapshot {
            cfg: &cfg,
            base_oid: &base_oid,
            tp: &tp,
            shared_mb: Some(&shared_mb),
        };
        let mut left =
            self.plan_train_batch_from_snapshot(&snap, &left_sel, left_exc, split_index, "")?;
        let mut right = self.plan_train_batch_from_snapshot(
            &snap,
            &right_sel,
            right_exc,
            dedup.len() - split_index,
            "",
        )?;
        if materialize {
            self.materialize_batch_plan(owner, name, &mut left, author)?;
            self.materialize_batch_plan(owner, name, &mut right, author)?;
        }
        Ok(graft_core::model::TrainBisectPlan {
            repo: left.repo.clone(),
            base_oid,
            input_changes: dedup,
            split_index,
            left,
            right,
        })
    }

    // -- #32 exact proof gate ---------------------------------------------

    /// Live policy triple + Persona-facing gate evaluation for one change.
    ///
    /// For terminal changes (`Merged` / `Closed`), preserves the persisted
    /// `c.base_oid` so `merge_proof` and `exact_attestations` remain bound to
    /// the base commit that authorized the merge rather than drifting onto the
    /// moved target tip (#36).
    pub fn persona_gate(&self, owner: &str, name: &str, c: &Change) -> CpResult<PersonaGate> {
        let cfg = self.store.get_repo(owner, name)?;
        let target = if c.target_branch.is_empty() {
            cfg.default_branch.clone()
        } else {
            c.target_branch.clone()
        };
        if is_hidden_target_branch(&target, &cfg.hide_ref_prefixes) {
            return Err(CpError::invalid(format!(
                "target branch {target} is in a reserved or hidden namespace"
            )));
        }
        let base_oid = if matches!(c.state, ChangeStateKind::Merged | ChangeStateKind::Closed)
            && !c.base_oid.is_empty()
        {
            c.base_oid.clone()
        } else {
            let base_res = self.dp.resolve_ref(ResolveRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: format!("refs/heads/{target}"),
                git_env: Vec::new(),
            });
            base_res
                .ok()
                .filter(|r| r.found)
                .map(|r| r.oid)
                .unwrap_or_default()
        };
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);
        let exact = if base_oid.is_empty() {
            Vec::new()
        } else {
            self.store
                .latest_attestations_exact(owner, name, &c.head_oid, &base_oid, &tp.policy_hash)
                .unwrap_or_default()
        };
        Ok(persona_gate_from(
            &tp.required_checks,
            &exact,
            &tp.policy_hash,
            &base_oid,
        ))
    }

    /// Batch Persona gate evaluation for a change listing: resolves each
    /// needed target branch once, loads each distinct base policy once, and
    /// resolves exact attestations in a single attestation scan.
    #[must_use]
    pub fn persona_gates_for_changes(
        &self,
        owner: &str,
        name: &str,
        changes: &[Change],
    ) -> Vec<PersonaGate> {
        if changes.is_empty() {
            return Vec::new();
        }
        let Ok(cfg) = self.store.get_repo(owner, name) else {
            return vec![PersonaGate::default(); changes.len()];
        };
        let mut resolved: HashMap<String, String> = HashMap::new();
        let mut base_oids: Vec<String> = Vec::with_capacity(changes.len());
        let mut hidden: Vec<bool> = Vec::with_capacity(changes.len());
        for c in changes {
            let target = if c.target_branch.is_empty() {
                cfg.default_branch.as_str()
            } else {
                c.target_branch.as_str()
            };
            let is_hidden = is_hidden_target_branch(target, &cfg.hide_ref_prefixes);
            hidden.push(is_hidden);
            let terminal = matches!(c.state, ChangeStateKind::Merged | ChangeStateKind::Closed)
                && !c.base_oid.is_empty();
            if is_hidden {
                base_oids.push(String::new());
            } else if terminal {
                base_oids.push(c.base_oid.clone());
            } else {
                let base = resolved.entry(target.to_string()).or_insert_with(|| {
                    self.dp
                        .resolve_ref(ResolveRefRequest {
                            owner: owner.to_string(),
                            name: name.to_string(),
                            rev: format!("refs/heads/{target}"),
                            git_env: Vec::new(),
                        })
                        .ok()
                        .filter(|r| r.found)
                        .map(|r| r.oid)
                        .unwrap_or_default()
                });
                base_oids.push(base.clone());
            }
        }
        let distinct_bases: Vec<&str> = base_oids
            .iter()
            .enumerate()
            .filter(|(i, _)| !hidden[*i])
            .map(|(_, b)| b.as_str())
            .collect();
        let policies = self.load_trusted_policies_batch(&cfg, &distinct_bases, &[]);
        let mut query_idx: Vec<Option<usize>> = vec![None; changes.len()];
        let mut queries: Vec<(String, String, String)> = Vec::new();
        for (i, c) in changes.iter().enumerate() {
            if hidden[i] {
                continue;
            }
            let base = &base_oids[i];
            if base.is_empty() {
                continue;
            }
            let Some(tp) = policies.get(base.as_str()) else {
                continue;
            };
            query_idx[i] = Some(queries.len());
            queries.push((c.head_oid.clone(), base.clone(), tp.policy_hash.clone()));
        }
        let exacts = if queries.is_empty() {
            Vec::new()
        } else {
            self.store
                .latest_attestations_exact_batch(owner, name, &queries)
                .unwrap_or_else(|_| vec![Vec::new(); queries.len()])
        };
        changes
            .iter()
            .enumerate()
            .map(|(i, _c)| {
                if hidden[i] {
                    return PersonaGate::default();
                }
                let Some(tp) = policies.get(&base_oids[i]) else {
                    return PersonaGate::default();
                };
                let exact: &[Attestation] = query_idx[i]
                    .and_then(|q| exacts.get(q))
                    .map_or(&[], Vec::as_slice);
                persona_gate_from(&tp.required_checks, exact, &tp.policy_hash, &base_oids[i])
            })
            .collect()
    }

    /// Resolve the live base OID + trusted policy for a repo (policy endpoint).
    pub fn live_policy(&self, owner: &str, name: &str) -> CpResult<(String, TrustedPolicy)> {
        let cfg = self.store.get_repo(owner, name)?;
        let base_oid = self
            .dp
            .resolve_ref(ResolveRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: format!("refs/heads/{}", cfg.default_branch),
                git_env: Vec::new(),
            })
            .map(|r| r.oid)
            .unwrap_or_default();
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);
        Ok((base_oid, tp))
    }

    // -- #25 speculative train execution controller ------------------------

    /// Materialize the speculative merge-tree chain onto
    /// `refs/graft/train/<branch>/<pos>` without a worktree.
    ///
    /// Clean candidates are chained with `git merge-tree --write-tree` and
    /// minted via `commit-tree` + CAS `update-ref`. A slot's commit OID is
    /// preserved across calls whenever its `(parent, tree)` is unchanged so
    /// attestations bound to the speculative commit stay valid.
    pub fn materialize_train(&self, owner: &str, name: &str) -> CpResult<TrainReport> {
        let mutation_lock = self.repo_mutation_lock(owner, name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        self.materialize_train_as(owner, name, "graft-train")
    }

    fn materialize_train_as(&self, owner: &str, name: &str, author: &str) -> CpResult<TrainReport> {
        let cfg = self.store.get_repo(owner, name)?;
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        })?;
        let mut report = TrainReport {
            repo: cfg.full_name(),
            base_branch: cfg.default_branch.clone(),
            base_oid: base_res.oid.clone(),
            final_tree_oid: String::new(),
            clean_count: 0,
            blocked_count: 0,
            cumulative_hotspots: BTreeMap::new(),
            entries: Vec::new(),
            generated_at: timex::now(),
        };
        if !base_res.found || base_res.oid.is_empty() {
            return Ok(report);
        }
        let base_oid = base_res.oid;
        let mut cur_tree = self.resolve_train_base_tree(owner, name, &base_oid)?;
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);

        let mut changes: Vec<Change> = self
            .active_changes(owner, name)?
            .into_iter()
            .filter(|c| change_target_branch(c, &cfg) == cfg.default_branch.as_str())
            .collect();
        changes.sort_by(|a, b| {
            let qa = a.state == ChangeStateKind::Queued;
            let qb = b.state == ChangeStateKind::Queued;
            match (qa, qb) {
                (true, false) => std::cmp::Ordering::Less,
                (false, true) => std::cmp::Ordering::Greater,
                _ => a.number.cmp(&b.number),
            }
        });

        let train_prefix = format!("refs/graft/train/{}/", cfg.default_branch);
        let existing = self
            .dp
            .list_refs(RepoKey {
                owner: owner.to_string(),
                name: name.to_string(),
            })
            .unwrap_or_default();
        let mut existing_positions: HashMap<i64, String> = HashMap::new();
        for r in &existing {
            if let Some(suffix) = r.name.strip_prefix(&train_prefix)
                && let Ok(pos) = suffix.parse::<i64>()
            {
                existing_positions.insert(pos, r.oid.clone());
            }
        }

        let mut prev_commit = base_oid.clone();
        let mut pos: i64 = 0;
        for c in &changes {
            if c.draft {
                report
                    .entries
                    .push(skipped_train_entry(c, &base_oid, "draft", Vec::new()));
                continue;
            }
            // Evicted at this exact head: excluded until a new commit lands.
            if !c.train_evicted_head_oid.is_empty() && c.train_evicted_head_oid == c.head_oid {
                report.entries.push(skipped_train_entry(
                    c,
                    &base_oid,
                    "evicted from speculative train",
                    c.hotspot_hits.clone(),
                ));
                continue;
            }

            let preview = self.preview_train_slot(&cfg, &base_oid, &cur_tree, c, &tp)?;
            let mr = match preview {
                TrainSlotPreview::Clean { mr } => mr,
                TrainSlotPreview::Blocked { entry } => {
                    report.blocked_count += 1;
                    report.entries.push(entry);
                    continue;
                }
            };
            let auto_resolved = !mr.auto_resolved_paths.is_empty();

            let pos_after = pos + 1;
            let new_tree = mr.tree_oid.clone();
            let resolved_paths = mr.auto_resolved_paths.clone();
            pos = pos_after;
            let slot_ref = format!("{train_prefix}{pos}");
            let spec_commit =
                self.reuse_or_mint_commit(owner, name, c, &new_tree, &prev_commit, author)?;
            let expected_old = existing_positions
                .get(&pos)
                .cloned()
                .unwrap_or_else(|| ZERO_OID.to_string());
            self.run_fenced_epoch(owner, name, |epoch| {
                self.dp.update_ref(UpdateRefRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    r#ref: slot_ref.clone(),
                    new_oid: spec_commit.clone(),
                    expected_old_oid: expected_old.clone(),
                    fencing_epoch: epoch,
                })
            })?;
            existing_positions.insert(pos, spec_commit.clone());

            // Atomic guard: never resurrect a change that was concurrently
            // Closed/Merged (or whose head moved) from the stale snapshot.
            let snapshot_head = c.head_oid.clone();
            let updated = self.store.update_change_if(
                owner,
                name,
                c.number,
                |latest| {
                    matches!(
                        latest.state,
                        ChangeStateKind::Open | ChangeStateKind::Queued
                    ) && latest.head_oid == snapshot_head
                },
                |latest| {
                    latest.train_position = pos;
                    latest.speculative_tree_oid = new_tree.clone();
                    latest.speculative_commit_oid = spec_commit.clone();
                    // A new head invalidates any prior eviction marker.
                    latest.train_evicted_head_oid.clear();
                    latest.updated_at = timex::now();
                },
            )?;
            if updated.is_none() {
                // Change was closed/merged concurrently; drop the just-minted
                // slot ref so it cannot be landed from this stale pass.
                let _ = self.run_fenced_epoch(owner, name, |epoch| {
                    self.dp.update_ref(UpdateRefRequest {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        r#ref: slot_ref.clone(),
                        new_oid: ZERO_OID.to_string(),
                        expected_old_oid: spec_commit.clone(),
                        fencing_epoch: epoch,
                    })
                });
                existing_positions.remove(&pos);
                pos -= 1;
                continue;
            }

            cur_tree = new_tree;
            prev_commit = spec_commit.clone();
            report.clean_count += 1;
            for h in &c.hotspot_hits {
                report
                    .cumulative_hotspots
                    .entry(h.clone())
                    .or_default()
                    .push(c.number);
            }
            report.entries.push(TrainEntry {
                position: pos,
                change_number: c.number,
                change_id: c.change_id.clone(),
                title: c.title.clone(),
                base_oid: base_oid.clone(),
                head_oid: c.head_oid.clone(),
                status: TrainEntryStatus::Clean,
                cumulative_tree_oid: cur_tree.clone(),
                speculative_commit_oid: spec_commit,
                conflict_paths: Vec::new(),
                mechanical_only: auto_resolved,
                hotspot_hits: c.hotspot_hits.clone(),
                reason: if auto_resolved {
                    format!("mechanically resolved: {}", resolved_paths.join(", "))
                } else {
                    String::new()
                },
                auto_resolved_paths: resolved_paths,
            });
        }

        // Delete leftover trailing slot refs beyond k.
        let stale: Vec<i64> = existing_positions
            .keys()
            .copied()
            .filter(|p| *p > pos)
            .collect();
        for stale_pos in stale {
            let ref_name = format!("{train_prefix}{stale_pos}");
            let expected_old = existing_positions
                .get(&stale_pos)
                .cloned()
                .unwrap_or_else(|| ZERO_OID.to_string());
            self.run_fenced_epoch(owner, name, |epoch| {
                self.dp.update_ref(UpdateRefRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    r#ref: ref_name.clone(),
                    new_oid: ZERO_OID.to_string(),
                    expected_old_oid: expected_old.clone(),
                    fencing_epoch: epoch,
                })
            })?;
        }

        report.final_tree_oid = cur_tree;
        Ok(report)
    }

    /// Reuse a persisted speculative commit when its `(parent, tree)` still
    /// match; otherwise mint a fresh `commit-tree` commit.
    fn reuse_or_mint_commit(
        &self,
        owner: &str,
        name: &str,
        c: &Change,
        tree_oid: &str,
        parent_oid: &str,
        author: &str,
    ) -> CpResult<String> {
        if !c.speculative_commit_oid.is_empty()
            && c.speculative_tree_oid == tree_oid
            && let Ok(meta) = self.dp.commit_info(CommitInfoRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: c.speculative_commit_oid.clone(),
                git_env: Vec::new(),
            })
            && meta.tree_oid == tree_oid
            && meta.parents.first().is_some_and(|p| p == parent_oid)
        {
            return Ok(c.speculative_commit_oid.clone());
        }
        let author_email = format!("{author}@nwverse.local");
        let message = self.build_land_commit_message(owner, name, c);
        let resp = self.dp.commit_tree(CommitTreeRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            tree_oid: tree_oid.to_string(),
            parent_oid: parent_oid.to_string(),
            author_name: author.to_string(),
            author_email,
            message,
            git_env: Vec::new(),
        })?;
        Ok(resp.commit_oid)
    }

    /// Execute one train pass: evict the first failing slot, land the longest
    /// passing contiguous prefix atomically, then re-materialize.
    pub fn execute_train(
        &self,
        owner: &str,
        name: &str,
        actor: &str,
    ) -> CpResult<TrainExecutionReport> {
        let mutation_lock = self.repo_mutation_lock(owner, name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = self.store.get_repo(owner, name)?;
        if cfg.mode == graft_core::model::RepoModeKind::ShadowWriteThrough {
            return Err(CpError::invalid(format!(
                "repository {} is in shadow_write_through mode, which delegates {} to \
                 its upstream and force-mirrors it every sync; train lands are rolled \
                 back. Switch to mode=primary with upstream_url and use PeerReconcile \
                 (POST /peer/sync)",
                cfg.full_name(),
                cfg.default_branch
            )));
        }
        if cfg.mode == graft_core::model::RepoModeKind::ShadowReadOnly {
            return Err(CpError::invalid(format!(
                "repository {} is in shadow_read_only mode; upstream owns {}",
                cfg.full_name(),
                cfg.default_branch
            )));
        }
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{}", cfg.default_branch),
            git_env: Vec::new(),
        })?;
        if !base_res.found || base_res.oid.trim().is_empty() {
            return Err(CpError::invalid(format!(
                "default branch {} of {}/{} does not resolve",
                cfg.default_branch, cfg.owner, cfg.name
            )));
        }
        let base_oid = base_res.oid;
        let tp = self.load_trusted_policy(&cfg, &base_oid, &[]);

        let materialized = self.materialize_train_as(owner, name, "graft-train")?;
        let mut slots: Vec<&TrainEntry> = materialized
            .entries
            .iter()
            .filter(|e| e.status == TrainEntryStatus::Clean && e.position > 0)
            .filter(|e| {
                self.store
                    .get_change(owner, name, e.change_number)
                    .ok()
                    .is_some_and(|c| change_target_branch(&c, &cfg) == cfg.default_branch.as_str())
            })
            .collect();
        slots.sort_by_key(|e| e.position);

        let key = format!("{owner}/{name}");
        let mut evicted_numbers: Vec<i64> = Vec::new();
        let mut landed_numbers: Vec<i64> = Vec::new();

        // 1) Find the first slot with a non-base failure and evict it.
        let mut evict: Option<(i64, String)> = None;
        for e in &slots {
            let exact = self.store.latest_attestations_exact(
                owner,
                name,
                &e.speculative_commit_oid,
                &base_oid,
                &tp.policy_hash,
            )?;
            if attestation_gate_decision(&tp.required_checks, &exact)
                == GraftReconcileGatesAttestationDecision::Evict
                && let Some(check) = first_eviction_failure(&tp.required_checks, &exact)
            {
                evict = Some((e.change_number, check));
                break;
            }
        }
        if let Some((number, check)) = evict {
            let reason = format!("evicted from speculative train: {check} failed");
            let evicted_entry = slots.iter().find(|e| e.change_number == number);
            let snapshot_head = evicted_entry.map(|e| e.head_oid.clone());
            let snapshot_spec = evicted_entry.map(|e| e.speculative_commit_oid.clone());
            let updated = self.store.update_change_if(
                owner,
                name,
                number,
                |latest| {
                    matches!(
                        latest.state,
                        ChangeStateKind::Open | ChangeStateKind::Queued
                    ) && snapshot_head
                        .as_deref()
                        .is_none_or(|h| latest.head_oid == h)
                        && snapshot_spec
                            .as_deref()
                            .is_none_or(|s| latest.speculative_commit_oid == s)
                },
                |c| {
                    c.train_evicted_head_oid = c.head_oid.clone();
                    c.train_position = 0;
                    c.speculative_tree_oid.clear();
                    c.speculative_commit_oid.clear();
                    c.mergeability.reason = reason;
                    c.updated_at = timex::now();
                },
            )?;
            if updated.is_some() {
                evicted_numbers.push(number);
                self.store.emit(
                    &key,
                    "train.evicted",
                    serde_json::json!({"number": number, "check": check, "actor": actor}),
                );
            }
        }

        // 2) Longest contiguous passing prefix.
        let mut passing: Vec<&TrainEntry> = Vec::new();
        for e in &slots {
            let exact = self.store.latest_attestations_exact(
                owner,
                name,
                &e.speculative_commit_oid,
                &base_oid,
                &tp.policy_hash,
            )?;
            if slot_passes(&tp.required_checks, &exact) {
                passing.push(e);
            } else {
                break;
            }
        }

        let mut aborted_prefix = false;
        let mut landing_guard_missed = false;
        if !passing.is_empty() {
            // Revalidate every prefix slot against the live store before
            // advancing the branch ref: a slot closed/merged or whose head or
            // speculative commit changed makes the materialized prefix stale.
            let prefix_valid = passing.iter().all(|e| {
                self.store
                    .get_change(owner, name, e.change_number)
                    .ok()
                    .is_some_and(|latest| {
                        matches!(
                            latest.state,
                            ChangeStateKind::Open | ChangeStateKind::Queued
                        ) && latest.head_oid == e.head_oid
                            && latest.speculative_commit_oid == e.speculative_commit_oid
                    })
            });
            if !prefix_valid {
                aborted_prefix = true;
            } else {
                let tip = passing
                    .last()
                    .expect("non-empty prefix")
                    .speculative_commit_oid
                    .clone();
                self.run_fenced_epoch(owner, name, |epoch| {
                    self.dp.update_ref(UpdateRefRequest {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        r#ref: format!("refs/heads/{}", cfg.default_branch),
                        new_oid: tip.clone(),
                        expected_old_oid: base_oid.clone(),
                        fencing_epoch: epoch,
                    })
                })?;
                // Mark the passing prefix Merged only after every per-slot CAS
                // guard succeeds. If any guard misses after the branch ref was
                // advanced, roll back already-marked slots, stop marking the
                // rest, and revert the branch ref with a compensating CAS.
                let mut merged_saved: Vec<(i64, Change, Change)> = Vec::new();
                let mut guard_missed = false;
                for e in &passing {
                    let merged_oid = e.speculative_commit_oid.clone();
                    let snapshot_head = e.head_oid.clone();
                    let snapshot_spec = e.speculative_commit_oid.clone();
                    let prev = match self.store.get_change(owner, name, e.change_number) {
                        Ok(prev) => prev,
                        Err(_) => {
                            guard_missed = true;
                            break;
                        }
                    };
                    let saved = match self.store.update_change_if(
                        owner,
                        name,
                        e.change_number,
                        |latest| {
                            matches!(
                                latest.state,
                                ChangeStateKind::Open | ChangeStateKind::Queued
                            ) && latest.head_oid == snapshot_head
                                && latest.speculative_commit_oid == snapshot_spec
                        },
                        |c| {
                            c.state = ChangeStateKind::Merged;
                            c.base_oid = base_oid.clone();
                            c.merged_commit_oid = merged_oid.clone();
                            c.train_position = 0;
                            c.speculative_tree_oid.clear();
                            c.speculative_commit_oid.clear();
                            c.updated_at = timex::now();
                        },
                    ) {
                        Ok(saved) => saved,
                        Err(_) => {
                            guard_missed = true;
                            break;
                        }
                    };
                    let Some(saved) = saved else {
                        guard_missed = true;
                        break;
                    };
                    merged_saved.push((e.change_number, prev, saved));
                }
                if guard_missed {
                    landing_guard_missed = true;
                    // Compensating CAS branch revert FIRST: tip -> base_oid.
                    let revert = self.run_fenced_epoch(owner, name, |epoch| {
                        self.dp.update_ref(UpdateRefRequest {
                            owner: owner.to_string(),
                            name: name.to_string(),
                            r#ref: format!("refs/heads/{}", cfg.default_branch),
                            new_oid: base_oid.clone(),
                            expected_old_oid: tip.clone(),
                            fencing_epoch: epoch,
                        })
                    });
                    let branch_at_base = match revert {
                        Ok(()) => true,
                        Err(_) => self
                            .dp
                            .resolve_ref(ResolveRefRequest {
                                owner: owner.to_string(),
                                name: name.to_string(),
                                rev: format!("refs/heads/{}", cfg.default_branch),
                                git_env: Vec::new(),
                            })
                            .map(|r| r.found && r.oid == base_oid)
                            .unwrap_or(false),
                    };
                    if branch_at_base {
                        // Branch confirmed back at base_oid: undo any slots we
                        // already flipped to Merged in this pass.
                        for (number, prev, saved) in merged_saved.iter().rev() {
                            if let Err(e) = self.store.update_change_if(
                                owner,
                                name,
                                *number,
                                |latest| {
                                    latest.state == ChangeStateKind::Merged
                                        && latest.merged_commit_oid == saved.merged_commit_oid
                                },
                                |c| {
                                    *c = prev.clone();
                                },
                            ) {
                                timex::log_line(format!(
                                    "train compensation: restore #{number} on {owner}/{name} failed: {e}"
                                ));
                            }
                        }
                    } else {
                        // Revert could not be confirmed: preserve the landed /
                        // Merged consistency and surface an explicit error.
                        // Reconcile every passing change whose speculative
                        // commit is now on `tip` (including slots not yet
                        // marked Merged before the guard miss) so CP state
                        // matches the branch ref.
                        let mut reconciled: Vec<(i64, Change)> = merged_saved
                            .iter()
                            .map(|(number, _, saved)| (*number, saved.clone()))
                            .collect();
                        for e in &passing {
                            if reconciled.iter().any(|(n, _)| *n == e.change_number) {
                                continue;
                            }
                            let snapshot_head = e.head_oid.clone();
                            let snapshot_spec = e.speculative_commit_oid.clone();
                            let merged_oid = e.speculative_commit_oid.clone();
                            match self.store.update_change_if(
                                owner,
                                name,
                                e.change_number,
                                |latest| {
                                    matches!(
                                        latest.state,
                                        ChangeStateKind::Open | ChangeStateKind::Queued
                                    ) && latest.head_oid == snapshot_head
                                        && latest.speculative_commit_oid == snapshot_spec
                                },
                                |c| {
                                    c.state = ChangeStateKind::Merged;
                                    c.base_oid = base_oid.clone();
                                    c.merged_commit_oid = merged_oid.clone();
                                    c.train_position = 0;
                                    c.speculative_tree_oid.clear();
                                    c.speculative_commit_oid.clear();
                                    c.updated_at = timex::now();
                                },
                            ) {
                                Ok(Some(saved)) => {
                                    reconciled.push((e.change_number, saved));
                                }
                                Ok(None) => {}
                                Err(err) => {
                                    timex::log_line(format!(
                                        "train compensation: reconcile #{} on {owner}/{name} failed: {err}",
                                        e.change_number
                                    ));
                                }
                            }
                        }
                        for (number, saved) in &reconciled {
                            if let Err(e) = self.store.auto_release_for_change(owner, name, saved) {
                                timex::log_line(format!(
                                    "train land auto_release {owner}/{name} #{number} failed: {e}"
                                ));
                            }
                            self.count_metric(owner, name, |m| m.lands_ok += 1);
                            self.store.emit(
                                &key,
                                "train.landed",
                                serde_json::json!({
                                    "number": number,
                                    "commit": saved.merged_commit_oid,
                                    "base_oid": base_oid,
                                    "actor": actor,
                                }),
                            );
                        }
                        // The branch tip landed: reflect the new base for
                        // remaining open changes, trigger durable peer push,
                        // and account for this train execution attempt before
                        // returning the compensation error.
                        self.recompute_open_mergeability(&cfg, &cfg.default_branch, &tip);
                        self.queue_peer_push(&cfg, &tip);
                        self.count_metric(owner, name, |m| m.train_executes += 1);
                        let merged_list: Vec<i64> = reconciled.iter().map(|(n, _)| *n).collect();
                        return Err(CpError::Storage(format!(
                            "train landing compensation failed for {owner}/{name}: branch {} could not be reverted to {base_oid}; changes {merged_list:?} remain merged",
                            cfg.default_branch
                        )));
                    }
                } else {
                    for (number, _, saved) in &merged_saved {
                        // #31: train land is also a Merged transition; release
                        // the author's matching leases and broadcast lease.released.
                        // A lease-release failure must never suppress the land
                        // metrics/events after the branch + Merged commit landed.
                        if let Err(e) = self.store.auto_release_for_change(owner, name, saved) {
                            timex::log_line(format!(
                                "train land auto_release {owner}/{name} #{number} failed: {e}"
                            ));
                        }
                        landed_numbers.push(*number);
                        // Train lands count toward the same durable lands_ok counter.
                        self.count_metric(owner, name, |m| m.lands_ok += 1);
                        self.store.emit(
                            &key,
                            "train.landed",
                            serde_json::json!({
                                "number": number,
                                "commit": saved.merged_commit_oid,
                                "base_oid": base_oid,
                                "actor": actor,
                            }),
                        );
                    }
                    if !landed_numbers.is_empty() {
                        // #27: recompute mergeability for all remaining open changes on
                        // the advanced default branch so in-flight PRs reflect the new tip.
                        self.recompute_open_mergeability(&cfg, &cfg.default_branch, &tip);
                        // Durable async peer push trigger after the branch advanced.
                        self.queue_peer_push(&cfg, &tip);
                    }
                }
            }
        }

        // 3) Re-materialize after any land/eviction onto the new base.
        let mut entries = materialized.entries;
        let mut new_base_oid = base_oid.clone();
        if !landed_numbers.is_empty()
            || !evicted_numbers.is_empty()
            || aborted_prefix
            || landing_guard_missed
        {
            let rematerialized = self.materialize_train_as(owner, name, "graft-train")?;
            entries = rematerialized.entries;
            new_base_oid = self
                .dp
                .resolve_ref(ResolveRefRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    rev: format!("refs/heads/{}", cfg.default_branch),
                    git_env: Vec::new(),
                })
                .map(|r| r.oid)
                .unwrap_or(base_oid.clone());
        }

        self.count_metric(owner, name, |m| m.train_executes += 1);
        Ok(TrainExecutionReport {
            repo: cfg.full_name(),
            base_branch: cfg.default_branch,
            old_base_oid: base_oid,
            new_base_oid,
            policy_hash: tp.policy_hash,
            landed_numbers,
            evicted_numbers,
            entries,
        })
    }

    // -- land --------------------------------------------------------------

    /// Fence and instruct the Data Plane to land a change using the default
    /// `Squash {}` strategy. Every terminal outcome is counted durably
    /// (`lands_ok` / `lands_failed`).
    pub fn land_change(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        actor: &str,
    ) -> CpResult<Change> {
        self.land_change_with_mode(
            owner,
            name,
            number,
            actor,
            graft_core::wire::LandMode::Squash {},
        )
    }

    /// Fence and instruct the Data Plane to land a change using an explicit
    /// [`graft_core::wire::LandMode`] (`squash`, `merge`, or `ff_only`), then
    /// recompute mergeability for all remaining open in-flight changes (#27).
    pub fn land_change_with_mode(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        actor: &str,
        mode: graft_core::wire::LandMode,
    ) -> CpResult<Change> {
        match self.land_change_inner(owner, name, number, actor, mode) {
            Ok(change) => {
                self.count_metric(owner, name, |m| m.lands_ok += 1);
                Ok(change)
            }
            Err(e) => {
                self.count_metric(owner, name, |m| m.lands_failed += 1);
                Err(e)
            }
        }
    }

    fn land_change_inner(
        &self,
        owner: &str,
        name: &str,
        number: i64,
        actor: &str,
        mode: graft_core::wire::LandMode,
    ) -> CpResult<Change> {
        let mutation_lock = self.repo_mutation_lock(owner, name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        let cfg = self.store.get_repo(owner, name)?;
        if cfg.mode == graft_core::model::RepoModeKind::ShadowReadOnly {
            return Err(CpError::invalid(format!(
                "repository {} is in shadow_read_only mode; upstream owns {}",
                cfg.full_name(),
                cfg.default_branch
            )));
        }
        if cfg.mode == graft_core::model::RepoModeKind::ShadowWriteThrough {
            return Err(CpError::invalid(format!(
                "repository {} is in shadow_write_through mode, which delegates \
                 {} to its upstream and force-mirrors it every sync; local lands are \
                 rolled back. Switch the repo to mode=primary with upstream_url and use \
                 PeerReconcile (POST /peer/sync) for lossless local land + symmetric \
                 convergence instead",
                cfg.full_name(),
                cfg.default_branch
            )));
        }
        let c = self.store.get_change(owner, name, number)?;
        let snapshot_head = c.head_oid.clone();
        if c.state == ChangeStateKind::Merged {
            return Ok(c);
        }
        if c.state == ChangeStateKind::Closed {
            return Err(CpError::invalid(format!(
                "change #{} is closed and cannot be landed",
                c.number
            )));
        }
        let target = if c.target_branch.is_empty() {
            cfg.default_branch.clone()
        } else {
            c.target_branch.clone()
        };
        if is_hidden_target_branch(&target, &cfg.hide_ref_prefixes) {
            return Err(CpError::invalid(format!(
                "target branch {target} is in a reserved or hidden namespace"
            )));
        }
        let base_res = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: format!("refs/heads/{target}"),
            git_env: Vec::new(),
        })?;
        if !base_res.found {
            return Err(CpError::invalid(format!(
                "target branch {target} does not exist"
            )));
        }
        // #32 exact `(base_oid, head_oid, policy_hash)` proof gate. Only
        // repositories that declare required checks enforce it; the legacy
        // path (empty required_checks) is untouched.
        let tp = self.load_trusted_policy(&cfg, &base_res.oid, &[]);
        if !tp.required_checks.is_empty() {
            let exact = self.store.latest_attestations_exact(
                owner,
                name,
                &c.head_oid,
                &base_res.oid,
                &tp.policy_hash,
            )?;
            let gate = evaluate_required_gate(&tp.required_checks, &exact);
            if !matches!(gate, RequiredGate::Passed {}) {
                return Err(CpError::PreconditionFailed(proof_gate_message(
                    &cfg.full_name(),
                    c.number,
                    &tp.required_checks,
                    &gate,
                    &base_res.oid,
                    &c.head_oid,
                    &tp.policy_hash,
                )));
            }
        }
        let fresh = self.store.get_change(owner, name, number)?;
        if fresh.state == ChangeStateKind::Merged {
            return Ok(fresh);
        }
        if fresh.state == ChangeStateKind::Closed {
            return Err(CpError::invalid(format!(
                "change #{} is closed and cannot be landed",
                fresh.number
            )));
        }
        if fresh.head_oid != snapshot_head {
            return Err(CpError::invalid(format!(
                "change #{} head changed concurrently; refusing to land stale head",
                fresh.number
            )));
        }
        let msg = self.build_land_commit_message(owner, name, &c);
        // A PeerReconcile divergence change carries the peer tip as its head;
        // landing it creates a genuine two-parent merge (local tip + peer tip)
        // so both sides' commits survive with zero loss.
        let second_parent_oid =
            if c.change_id.starts_with("peer-diverged-") && !c.head_oid.is_empty() {
                c.head_oid.clone()
            } else {
                String::new()
            };
        let land_res = self.run_fenced_epoch(owner, name, |epoch| {
            self.dp.land(LandRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                target_branch: target.clone(),
                expected_base: base_res.oid.clone(),
                head_oid: c.head_oid.clone(),
                actor: actor.to_string(),
                commit_message: msg.clone(),
                fencing_epoch: epoch,
                second_parent_oid: second_parent_oid.clone(),
                mode,
            })
        })?;
        if !land_res.clean {
            return Err(CpError::invalid(format!(
                "change #{} conflicts on {:?}",
                c.number, land_res.conflict_paths
            )));
        }
        let new_tip = land_res.commit_oid.clone();
        let merged_oid = land_res.commit_oid;
        let base_oid = base_res.oid;
        let saved = match self.store.update_change_if(
            owner,
            name,
            number,
            |latest| {
                matches!(
                    latest.state,
                    ChangeStateKind::Open | ChangeStateKind::Queued
                ) && latest.head_oid == snapshot_head
            },
            |updated| {
                updated.state = ChangeStateKind::Merged;
                updated.base_oid = base_oid;
                updated.merged_commit_oid = merged_oid;
                updated.updated_at = timex::now();
            },
        )? {
            Some(saved) => saved,
            None => {
                let current = self.store.get_change(owner, name, number)?;
                if current.state == ChangeStateKind::Merged {
                    return Ok(current);
                }
                return Err(CpError::invalid(format!(
                    "change #{} was closed or updated concurrently and cannot be landed",
                    current.number
                )));
            }
        };
        // #31: landing auto-releases the author's matching issue/path leases;
        // the store broadcasts `lease.released` for each one.
        let _released = self.store.auto_release_for_change(owner, name, &saved)?;
        // #27: recompute mergeability for all remaining open changes targeting
        // this branch so in-flight PRs immediately reflect the new tip.
        self.recompute_open_mergeability(&cfg, &target, &new_tip);
        // Durable async peer push trigger: never block `/land` on peer I/O.
        self.queue_peer_push(&cfg, &new_tip);
        Ok(saved)
    }

    /// Recompute mergeability for every open change targeting `target_branch`
    /// against `new_tip` in one batched Data Plane `batch_merge_tree` RPC (#27)
    /// and one batched store snapshot write (no per-PR WAL fsyncs).
    /// Best-effort: never fails an already-committed land.
    fn recompute_open_mergeability(&self, cfg: &RepoConfig, target_branch: &str, new_tip: &str) {
        if new_tip.is_empty() {
            return;
        }
        let Ok(active) = self.store.list_active_changes(&cfg.owner, &cfg.name) else {
            return;
        };
        let candidates: Vec<Change> = active
            .into_iter()
            .filter(|c| {
                c.state == ChangeStateKind::Open
                    && change_target_branch(c, cfg) == target_branch
                    && !c.head_oid.is_empty()
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        let jobs: Vec<MergeTreeJob> = candidates
            .iter()
            .map(|c| MergeTreeJob {
                merge_base: String::new(),
                tree_a: new_tip.to_string(),
                tree_b: c.head_oid.clone(),
                resolutions: Vec::new(),
            })
            .collect();
        let Ok(batch) = self.dp.batch_merge_tree(BatchMergeTreeRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            jobs,
            git_env: Vec::new(),
        }) else {
            return;
        };
        let tp = self.load_trusted_policy(cfg, new_tip, &[]);
        let now = timex::now();
        let mut updates = Vec::with_capacity(candidates.len());
        for (change, res) in candidates.into_iter().zip(batch.results) {
            let head_oid = change.head_oid.clone();
            let mergeability = if !res.error.is_empty() {
                Mergeability {
                    kind: MergeabilityKind::Unchecked,
                    base_oid: new_tip.to_string(),
                    head_oid: head_oid.clone(),
                    reason: res.error,
                    ..zero_mergeability()
                }
            } else if res.clean {
                Mergeability {
                    kind: MergeabilityKind::Clean,
                    base_oid: new_tip.to_string(),
                    head_oid: head_oid.clone(),
                    result_tree_oid: res.tree_oid,
                    ..zero_mergeability()
                }
            } else {
                let mechanical = is_mechanical_only(&tp, &res.conflict_paths);
                Mergeability {
                    kind: MergeabilityKind::Conflict,
                    base_oid: new_tip.to_string(),
                    head_oid: head_oid.clone(),
                    result_tree_oid: res.tree_oid,
                    conflict_paths: res.conflict_paths,
                    mechanical_only: mechanical,
                    reason: String::new(),
                }
            };
            updates.push(crate::store::MergeabilityUpdate {
                number: change.number,
                expected_head_oid: head_oid,
                mergeability,
            });
        }
        let _ = self
            .store
            .batch_update_mergeability(&cfg.owner, &cfg.name, updates, new_tip, &now);
    }

    /// Wake the unified background loop immediately after a local advance.
    fn notify_peer_wake(&self) {
        let (lock, cvar) = &*self.peer_wake;
        let mut count = lock.lock().expect("peer wake lock poisoned");
        *count += 1;
        cvar.notify_all();
    }

    /// Snapshot the peer wake counter before a reconcile pass so wakes that
    /// arrive mid-pass are never missed.
    fn peer_wake_count(&self) -> u64 {
        let (lock, _) = &*self.peer_wake;
        *lock.lock().expect("peer wake lock poisoned")
    }

    /// Block the calling (background) thread until a peer wake or `timeout`
    /// elapses, returning early when the wake counter advances past `start`.
    /// Stop checks are chunked so loop shutdown is prompt.
    fn wait_peer_wake(&self, stop: &AtomicBool, timeout: Duration, start: u64) {
        let (lock, cvar) = &*self.peer_wake;
        let deadline = std::time::Instant::now() + timeout;
        let mut count = lock.lock().expect("peer wake lock poisoned");
        loop {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return;
            }
            let chunk = remaining.min(Duration::from_millis(100));
            let (next, wait_result) = cvar
                .wait_timeout(count, chunk)
                .unwrap_or_else(|e| e.into_inner());
            count = next;
            if *count != start {
                return;
            }
            let _ = wait_result;
        }
    }

    /// Durably mark a Primary+upstream repo as having a local tip to push and
    /// wake the background reconciler. Called synchronously after a local land /
    /// train advance so `/land` never blocks on peer I/O.
    fn queue_peer_push(&self, cfg: &RepoConfig, new_local_oid: &str) {
        if cfg.mode != graft_core::model::RepoModeKind::Primary || cfg.upstream_url.is_empty() {
            return;
        }
        let key = cfg.full_name();
        // Callers (land/train) hold `mutation_lock`; taking `shadow_lock`
        // here would invert the `shadow -> mutation -> epoch` hierarchy.
        // The status write is persist-locked in the store and the wake below
        // guarantees the reconciler converges.
        let mut status = self
            .store
            .get_peer_status(&cfg.owner, &cfg.name)
            .ok()
            .flatten()
            .unwrap_or_else(|| PeerStatus {
                repo: key.clone(),
                peer_url: cfg.upstream_url.clone(),
                branch: cfg.default_branch.clone(),
                ..PeerStatus::default()
            });
        status.repo = key.clone();
        status.peer_url = cfg.upstream_url.clone();
        status.branch = cfg.default_branch.clone();
        if !new_local_oid.is_empty() {
            status.local_oid = new_local_oid.to_string();
        }
        status.state = PeerSyncState::PendingPush {};
        status.last_sync_at = timex::now();
        let _ = self.store.update_peer_status(&cfg.owner, &cfg.name, status);
        self.store.emit(
            &key,
            "peer.sync_queued",
            serde_json::json!({"local_oid": new_local_oid, "branch": cfg.default_branch}),
        );
        self.notify_peer_wake();
    }

    /// Reconcile one Primary repo with its symmetric peer using the closed
    /// 4-way state machine. Every outcome is durably persisted; peer outages
    /// are recorded as retryable status and the call returns `Ok(status)`.
    pub fn reconcile_peer(&self, owner: &str, name: &str) -> CpResult<PeerStatus> {
        self.reconcile_peer_attempt(owner, name, true)
    }

    /// Single reconcile pass; `allow_retry` permits one full re-probe/reconcile
    /// retry after a fast-forward CAS conflict.
    fn reconcile_peer_attempt(
        &self,
        owner: &str,
        name: &str,
        allow_retry: bool,
    ) -> CpResult<PeerStatus> {
        let cfg = self.store.get_repo(owner, name)?;
        if peer_reconcile_action(cfg.mode, &PeerRelation::Equal {})
            == GraftReconcileGatesReconcileAction::RejectNonPrimary
        {
            return Err(CpError::invalid(format!(
                "peer reconcile requires mode=primary (got {}) for {}",
                cfg.mode.as_str(),
                cfg.full_name()
            )));
        }
        if cfg.upstream_url.trim().is_empty() {
            return Err(CpError::invalid(format!(
                "peer reconcile requires a non-empty upstream_url for {}",
                cfg.full_name()
            )));
        }
        let key = cfg.full_name();
        let branch = cfg.default_branch.clone();
        // `shadow_lock` serializes per-repo reconcile while WAN probes/pushes
        // run outside `mutation_lock`; lock order is shadow -> mutation -> epoch.
        let lock = self.repo_shadow_lock(&key);
        let _guard = lock.lock().expect("shadow lock poisoned");

        let prev = self.store.get_peer_status(owner, name).ok().flatten();
        let base_status = || -> PeerStatus {
            prev.clone().unwrap_or_else(|| PeerStatus {
                repo: key.clone(),
                peer_url: cfg.upstream_url.clone(),
                branch: branch.clone(),
                ..PeerStatus::default()
            })
        };

        let probe = self.dp.probe_peer_ref(PeerProbeRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            peer_url: cfg.upstream_url.clone(),
            branch: branch.clone(),
        });

        let probe = match probe {
            Ok(p) => p,
            Err(e) => {
                // Network/outage boundary: resolve the current local tip best
                // effort to decide pending-push vs failed.
                let local_now = self
                    .dp
                    .resolve_ref(ResolveRefRequest {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        rev: format!("refs/heads/{branch}"),
                        git_env: Vec::new(),
                    })
                    .map(|r| r.oid)
                    .unwrap_or_default();
                let prev_state = prev.as_ref().map(|p| p.state.clone()).unwrap_or_default();
                let last_synced = prev
                    .as_ref()
                    .map(|p| p.last_synced_oid.clone())
                    .unwrap_or_default();
                let pending = matches!(prev_state, PeerSyncState::PendingPush {})
                    || (!local_now.is_empty() && local_now != last_synced);
                let mut st = base_status();
                st.repo = key.clone();
                st.peer_url = cfg.upstream_url.clone();
                st.branch = branch.clone();
                if !local_now.is_empty() {
                    st.local_oid = local_now;
                }
                st.state = if pending {
                    PeerSyncState::PendingPush {}
                } else {
                    PeerSyncState::Failed {}
                };
                st.last_error = e.to_string();
                st.consecutive_failures = prev
                    .as_ref()
                    .map(|p| p.consecutive_failures)
                    .unwrap_or(0)
                    .saturating_add(1);
                st.last_sync_at = timex::now();
                {
                    let mutation_lock = self.repo_mutation_lock(owner, name);
                    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                    self.store
                        .update_peer_status_and_metrics(owner, name, st.clone(), |m| {
                            m.peer_reconcile_failed += 1
                        })?;
                }
                self.store.emit(
                    &key,
                    "peer.sync_failed",
                    serde_json::json!({
                        "error": e.to_string(),
                        "consecutive_failures": st.consecutive_failures,
                        "state": st.state.kind_str(),
                    }),
                );
                return Ok(st);
            }
        };

        let mut st = base_status();
        st.repo = key.clone();
        st.peer_url = cfg.upstream_url.clone();
        st.branch = branch.clone();
        st.local_oid = probe.local_oid.clone();
        st.peer_oid = probe.peer_oid.clone();
        st.relation = probe.relation.clone();
        st.last_sync_at = timex::now();

        match peer_reconcile_action(cfg.mode, &probe.relation) {
            GraftReconcileGatesReconcileAction::RejectNonPrimary => Err(CpError::invalid(format!(
                "peer reconcile requires mode=primary (got {}) for {}",
                cfg.mode.as_str(),
                cfg.full_name()
            ))),
            GraftReconcileGatesReconcileAction::NoOpSynced => {
                if !st.staged_oid.is_empty() && self.cleanup_peer_staging_ref(&cfg, &branch) {
                    st.staged_oid.clear();
                    st.staged_at = None;
                }
                st.state = PeerSyncState::Synced {};
                st.last_synced_oid = probe.local_oid.clone();
                st.consecutive_failures = 0;
                st.last_error = String::new();
                st.diverged_archive_ref.clear();
                st.diverged_change_number = 0;
                st.last_diverged_peer_oid.clear();
                {
                    let mutation_lock = self.repo_mutation_lock(owner, name);
                    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = self.store.close_stale_peer_diverged_changes(
                        owner,
                        name,
                        &branch,
                        None,
                        "resolved: branch converged",
                    );
                    self.store
                        .update_peer_status_and_metrics(owner, name, st.clone(), |m| {
                            m.peer_reconcile_ok += 1
                        })?;
                }
                Ok(st)
            }
            GraftReconcileGatesReconcileAction::FastForwardLocal => {
                // Always CAS against the observed local OID. For `PeerOnly`
                // the observed state is "ref absent", encoded by git as the
                // all-zero old OID; never omit it or a concurrent local commit
                // is clobbered.
                let expected_old_oid = if probe.local_oid.is_empty() {
                    ZERO_OID.to_string()
                } else {
                    probe.local_oid.clone()
                };
                let cas = {
                    let mutation_lock = self.repo_mutation_lock(owner, name);
                    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                    self.run_fenced_epoch(owner, name, |epoch| {
                        self.dp.update_ref(UpdateRefRequest {
                            owner: owner.to_string(),
                            name: name.to_string(),
                            r#ref: format!("refs/heads/{branch}"),
                            new_oid: probe.peer_oid.clone(),
                            expected_old_oid: expected_old_oid.clone(),
                            fencing_epoch: epoch,
                        })
                    })
                };
                if let Err(e) = cas {
                    if allow_retry {
                        // Release the shadow lock before re-probing so the retry
                        // re-runs the full state machine.
                        drop(_guard);
                        return self.reconcile_peer_attempt(owner, name, false);
                    }
                    st.state = PeerSyncState::Failed {};
                    st.last_error = e.to_string();
                    st.consecutive_failures = st.consecutive_failures.saturating_add(1);
                    {
                        let mutation_lock = self.repo_mutation_lock(owner, name);
                        let _mutation_guard =
                            mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                        self.store.update_peer_status_and_metrics(
                            owner,
                            name,
                            st.clone(),
                            |m| m.peer_reconcile_failed += 1,
                        )?;
                    }
                    self.store.emit(
                        &key,
                        "peer.sync_failed",
                        serde_json::json!({"error": e.to_string(), "phase": "fast_forward"}),
                    );
                    return Ok(st);
                }
                if !st.staged_oid.is_empty() && self.cleanup_peer_staging_ref(&cfg, &branch) {
                    st.staged_oid.clear();
                    st.staged_at = None;
                }
                st.state = PeerSyncState::Synced {};
                st.local_oid = probe.peer_oid.clone();
                st.last_synced_oid = probe.peer_oid.clone();
                st.consecutive_failures = 0;
                st.last_error = String::new();
                st.diverged_archive_ref.clear();
                st.diverged_change_number = 0;
                st.last_diverged_peer_oid.clear();
                {
                    let mutation_lock = self.repo_mutation_lock(owner, name);
                    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = self.store.close_stale_peer_diverged_changes(
                        owner,
                        name,
                        &branch,
                        None,
                        "resolved: fast-forwarded to peer",
                    );
                    self.store
                        .update_peer_status_and_metrics(owner, name, st.clone(), |m| {
                            m.peer_reconcile_ok += 1;
                            m.peer_fast_forwards += 1;
                        })?;
                }
                self.recompute_open_mergeability(&cfg, &branch, &probe.peer_oid);
                self.store.emit(
                    &key,
                    "peer.fast_forwarded",
                    serde_json::json!({"peer_oid": probe.peer_oid, "branch": branch}),
                );
                Ok(st)
            }
            GraftReconcileGatesReconcileAction::PushUpstream => {
                let ref_name = format!("refs/heads/{branch}");
                let push = self.dp.push_upstream(UpstreamPushRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    upstream_url: cfg.upstream_url.clone(),
                    source_ref: ref_name.clone(),
                    dest_ref: ref_name,
                    default_branch: branch.clone(),
                    policy: UpstreamPushPolicy::DefaultBranchFastForward {},
                });
                match push {
                    Ok(_) => {
                        if !st.staged_oid.is_empty() && self.cleanup_peer_staging_ref(&cfg, &branch)
                        {
                            st.staged_oid.clear();
                            st.staged_at = None;
                        }
                        st.state = PeerSyncState::Synced {};
                        st.peer_oid = probe.local_oid.clone();
                        st.last_synced_oid = probe.local_oid.clone();
                        st.consecutive_failures = 0;
                        st.last_error = String::new();
                        st.diverged_archive_ref.clear();
                        st.diverged_change_number = 0;
                        st.last_diverged_peer_oid.clear();
                        {
                            let mutation_lock = self.repo_mutation_lock(owner, name);
                            let _mutation_guard =
                                mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                            let _ = self.store.close_stale_peer_diverged_changes(
                                owner,
                                name,
                                &branch,
                                None,
                                "resolved: pushed converged branch to peer",
                            );
                            self.store.update_peer_status_and_metrics(
                                owner,
                                name,
                                st.clone(),
                                |m| {
                                    m.peer_reconcile_ok += 1;
                                    m.peer_pushes += 1;
                                },
                            )?;
                        }
                        self.store.emit(
                            &key,
                            "peer.pushed",
                            serde_json::json!({"local_oid": probe.local_oid, "branch": branch}),
                        );
                        Ok(st)
                    }
                    Err(e) => self.handle_peer_push_rejected(
                        &cfg,
                        &branch,
                        &probe.local_oid,
                        st,
                        &e.to_string(),
                    ),
                }
            }
            GraftReconcileGatesReconcileAction::MarkDiverged => {
                let merge_base = match probe.relation {
                    PeerRelation::Diverged { merge_base } => merge_base,
                    _ => String::new(),
                };
                // Clean up any stale staging ref left over before divergence so
                // GitHub never leaks orphaned `refs/heads/graft-sync/<branch>`.
                if !st.staged_oid.is_empty() && self.cleanup_peer_staging_ref(&cfg, &branch) {
                    st.staged_oid.clear();
                    st.staged_at = None;
                }
                // Idempotent per peer OID: reuse the live archive + open change
                // without duplicating it.
                let already = prev.as_ref().is_some_and(|p| {
                    p.last_diverged_peer_oid == probe.peer_oid
                        && !p.diverged_archive_ref.is_empty()
                        && p.diverged_change_number > 0
                        && self
                            .store
                            .get_change(owner, name, p.diverged_change_number)
                            .map(|c| {
                                matches!(c.state, ChangeStateKind::Open | ChangeStateKind::Queued)
                            })
                            .unwrap_or(false)
                });
                if already {
                    let p = prev.expect("already implies prev");
                    st.state = PeerSyncState::Diverged {};
                    st.relation = PeerRelation::Diverged {
                        merge_base: merge_base.clone(),
                    };
                    st.diverged_archive_ref = p.diverged_archive_ref.clone();
                    st.diverged_change_number = p.diverged_change_number;
                    st.last_diverged_peer_oid = p.last_diverged_peer_oid.clone();
                    {
                        let mutation_lock = self.repo_mutation_lock(owner, name);
                        let _mutation_guard =
                            mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                        self.store.update_peer_status_and_metrics(
                            owner,
                            name,
                            st.clone(),
                            |m| m.peer_reconcile_ok += 1,
                        )?;
                    }
                    return Ok(st);
                }

                let short_len = 8.min(probe.peer_oid.len());
                let short8 = &probe.peer_oid[..short_len];
                let unix_secs = timex::now().unix_seconds();
                let archive_ref = format!("refs/graft/peer-diverged/{branch}/{unix_secs}-{short8}");
                {
                    let mutation_lock = self.repo_mutation_lock(owner, name);
                    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                    self.run_fenced_epoch(owner, name, |epoch| {
                        self.dp.update_ref(UpdateRefRequest {
                            owner: owner.to_string(),
                            name: name.to_string(),
                            r#ref: archive_ref.clone(),
                            new_oid: probe.peer_oid.clone(),
                            expected_old_oid: ZERO_OID.to_string(),
                            fencing_epoch: epoch,
                        })
                    })?;
                }

                let id_len = 12.min(probe.peer_oid.len());
                let change_id = format!("peer-diverged-{}", &probe.peer_oid[..id_len]);
                let mut change = zero_change();
                change.change_id = change_id.clone();
                change.title =
                    format!("peer diverged merge: {short8} on {branch} (archive {short8})");
                change.source_ref = archive_ref.clone();
                change.target_branch = branch.clone();
                change.head_oid = probe.peer_oid.clone();
                change.base_oid = merge_base.clone();
                change.state = ChangeStateKind::Open;
                change.author = Principal {
                    kind: PrincipalKind::Agent,
                    login: "graft-peer".to_string(),
                    ..zero_principal()
                };
                let evaluated = match self.evaluate_change(owner, name, &[], change) {
                    Ok((evaluated, _tp)) => evaluated,
                    Err(e) => return Err(e),
                };
                let saved = {
                    let mutation_lock = self.repo_mutation_lock(owner, name);
                    let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                    let saved = self.store.upsert_change(owner, name, evaluated)?;
                    let _ = self.store.close_stale_peer_diverged_changes(
                        owner,
                        name,
                        &branch,
                        Some(saved.number),
                        &format!("superseded by newer peer tip {short8}"),
                    );
                    st.state = PeerSyncState::Diverged {};
                    st.relation = PeerRelation::Diverged { merge_base };
                    st.diverged_archive_ref = archive_ref.clone();
                    st.diverged_change_number = saved.number;
                    st.last_diverged_peer_oid = probe.peer_oid.clone();
                    st.consecutive_failures = 0;
                    st.last_error = String::new();
                    self.store
                        .update_peer_status_and_metrics(owner, name, st.clone(), |m| {
                            m.peer_reconcile_ok += 1;
                            m.peer_diverged += 1;
                        })?;
                    saved
                };
                self.store.emit(
                    &key,
                    "peer.diverged",
                    serde_json::json!({
                        "change_number": saved.number,
                        "change_id": change_id,
                        "archive_ref": archive_ref,
                        "peer_oid": probe.peer_oid,
                    }),
                );
                Ok(st)
            }
        }
    }

    /// Evaluate a diverged peer tip against the current default branch and, if
    /// clean (or mechanically auto-resolvable), land it via `LandMode::Merge {}`
    /// and reconcile upstream without force-pushing. Semantic conflicts return
    /// `Ok(PeerHealReport { outcome: ConflictManualRequired { .. }, .. })`
    /// without mutating local refs, peer refs, or the open change.
    pub fn try_heal_diverged_peer(
        &self,
        owner: &str,
        name: &str,
        actor: &str,
    ) -> CpResult<PeerHealReport> {
        let cfg = self.store.get_repo(owner, name)?;
        if cairn_peer_self_heal_action(cfg.mode, &PeerRelation::Equal {}, false, true, 0)
            == GraftReconcileGatesPeerHealAction::RejectNonPrimary
        {
            return Err(CpError::invalid(format!(
                "peer heal requires mode=primary (got {}) for {}",
                cfg.mode.as_str(),
                cfg.full_name()
            )));
        }
        if cfg.upstream_url.trim().is_empty() {
            return Err(CpError::invalid(format!(
                "peer heal requires a non-empty upstream_url for {}",
                cfg.full_name()
            )));
        }
        let repo_key = cfg.full_name();
        let status = self
            .store
            .get_peer_status(owner, name)?
            .ok_or_else(|| CpError::conflict(format!("peer status missing for {repo_key}")))?;
        let effective_rel = effective_peer_heal_relation(&status);
        match cairn_peer_self_heal_action(
            cfg.mode,
            &effective_rel,
            true,
            true,
            status.consecutive_failures,
        ) {
            GraftReconcileGatesPeerHealAction::AutoMergeDiverged => {}
            GraftReconcileGatesPeerHealAction::RejectNonPrimary => {
                return Err(CpError::invalid(format!(
                    "peer heal requires mode=primary (got {}) for {repo_key}",
                    cfg.mode.as_str()
                )));
            }
            GraftReconcileGatesPeerHealAction::EscalateCircuitOpen => {
                return Err(CpError::conflict(format!(
                    "peer heal circuit open for {repo_key}: {} consecutive failures",
                    status.consecutive_failures
                )));
            }
            GraftReconcileGatesPeerHealAction::NoOp
            | GraftReconcileGatesPeerHealAction::BackoffRetry
            | GraftReconcileGatesPeerHealAction::OpenDivergedChange => {
                return Err(CpError::conflict(format!(
                    "repository {repo_key} is not in diverged state (state={})",
                    status.state.kind_str()
                )));
            }
        }
        let change_num = status.diverged_change_number;
        let change = self
            .store
            .get_change(owner, name, change_num)
            .map_err(|_| {
                CpError::conflict(format!(
                    "diverged change #{change_num} not found for {repo_key}"
                ))
            })?;
        if !matches!(
            change.state,
            ChangeStateKind::Open | ChangeStateKind::Queued
        ) || status.last_diverged_peer_oid.is_empty()
            || change.head_oid != status.last_diverged_peer_oid
            || change_target_branch(&change, &cfg) != cfg.default_branch
        {
            return Err(CpError::conflict(format!(
                "diverged change #{change_num} does not match open diverged peer tip for {repo_key}"
            )));
        }
        let (evaluated, _tp) = self.evaluate_change(owner, name, &[], change)?;
        let merge_clean = match evaluated.mergeability.kind {
            MergeabilityKind::Clean => true,
            MergeabilityKind::Conflict => evaluated.mergeability.mechanical_only,
            MergeabilityKind::Unchecked => false,
        };
        match cairn_peer_self_heal_action(
            cfg.mode,
            &effective_rel,
            merge_clean,
            true,
            status.consecutive_failures,
        ) {
            GraftReconcileGatesPeerHealAction::AutoMergeDiverged => {}
            GraftReconcileGatesPeerHealAction::OpenDivergedChange => {
                if evaluated.mergeability.kind == MergeabilityKind::Unchecked {
                    return Err(CpError::conflict(format!(
                        "unable to verify mergeability for diverged change #{change_num}: {}",
                        evaluated.mergeability.reason
                    )));
                }
                return Ok(PeerHealReport {
                    repo: repo_key,
                    change_number: change_num,
                    merged_commit_oid: String::new(),
                    outcome: PeerHealOutcome::ConflictManualRequired {
                        conflict_paths: evaluated.mergeability.conflict_paths,
                    },
                    peer_status: status,
                });
            }
            GraftReconcileGatesPeerHealAction::RejectNonPrimary => {
                return Err(CpError::invalid(format!(
                    "peer heal requires mode=primary (got {}) for {repo_key}",
                    cfg.mode.as_str()
                )));
            }
            GraftReconcileGatesPeerHealAction::EscalateCircuitOpen => {
                return Err(CpError::conflict(format!(
                    "peer heal circuit open for {repo_key}: {} consecutive failures",
                    status.consecutive_failures
                )));
            }
            GraftReconcileGatesPeerHealAction::NoOp
            | GraftReconcileGatesPeerHealAction::BackoffRetry => {
                return Err(CpError::conflict(format!(
                    "repository {repo_key} is not in diverged state (state={})",
                    status.state.kind_str()
                )));
            }
        }
        let actor = if actor.trim().is_empty() {
            "graft-peer-heal"
        } else {
            actor
        };
        let landed = match self.land_change_with_mode(
            owner,
            name,
            change_num,
            actor,
            graft_core::wire::LandMode::Merge {},
        ) {
            Ok(c) => c,
            Err(CpError::Invalid(ref msg))
                if evaluated.mergeability.kind == MergeabilityKind::Conflict
                    && msg.contains("conflicts on ") =>
            {
                return Ok(PeerHealReport {
                    repo: repo_key,
                    change_number: change_num,
                    merged_commit_oid: String::new(),
                    outcome: PeerHealOutcome::ConflictManualRequired {
                        conflict_paths: evaluated.mergeability.conflict_paths,
                    },
                    peer_status: status,
                });
            }
            Err(e) => return Err(e),
        };
        let peer_status = self.reconcile_peer(owner, name)?;
        self.store.emit(
            &repo_key,
            "peer.healed",
            serde_json::json!({
                "repo": repo_key,
                "change_number": change_num,
                "merged_commit_oid": landed.merged_commit_oid,
                "peer_state": peer_status.state.kind_str(),
                "actor": actor,
            }),
        );
        Ok(PeerHealReport {
            repo: repo_key,
            change_number: change_num,
            merged_commit_oid: landed.merged_commit_oid,
            outcome: PeerHealOutcome::HealedSynced {},
            peer_status,
        })
    }

    /// Opt-in automatic lossless peer-divergence heal gated by the
    /// Cairn-verified `decide_peer_self_heal` kernel.
    pub fn maybe_auto_heal_diverged_peer(
        &self,
        owner: &str,
        name: &str,
        actor: &str,
        auto_heal_enabled: bool,
    ) -> CpResult<Option<PeerHealReport>> {
        let cfg = self.store.get_repo(owner, name)?;
        let Some(status) = self.store.get_peer_status(owner, name)? else {
            return Ok(None);
        };
        let effective_rel = effective_peer_heal_relation(&status);
        match cairn_peer_self_heal_action(
            cfg.mode,
            &effective_rel,
            true,
            auto_heal_enabled,
            status.consecutive_failures,
        ) {
            GraftReconcileGatesPeerHealAction::AutoMergeDiverged => {
                self.try_heal_diverged_peer(owner, name, actor).map(Some)
            }
            GraftReconcileGatesPeerHealAction::RejectNonPrimary
            | GraftReconcileGatesPeerHealAction::EscalateCircuitOpen
            | GraftReconcileGatesPeerHealAction::OpenDivergedChange
            | GraftReconcileGatesPeerHealAction::BackoffRetry
            | GraftReconcileGatesPeerHealAction::NoOp => Ok(None),
        }
    }

    /// Losslessly heal a diverged peer tip, returning `CpError::Conflict` when
    /// semantic conflicts require manual resolution.
    pub fn heal_diverged_peer(
        &self,
        owner: &str,
        name: &str,
        actor: &str,
    ) -> CpResult<PeerHealReport> {
        let report = self.try_heal_diverged_peer(owner, name, actor)?;
        if let PeerHealOutcome::ConflictManualRequired { conflict_paths } = report.outcome {
            return Err(CpError::conflict(format!(
                "diverged peer change #{} conflicts on [{}]; manual resolution required",
                report.change_number,
                conflict_paths.join(", ")
            )));
        }
        Ok(report)
    }

    fn record_quarantine_reject(
        &self,
        owner: &str,
        name: &str,
        ref_name: &str,
        code: &str,
        rule_id: &str,
        summary: &str,
    ) {
        self.count_metric(owner, name, |m| m.quarantine_rejected += 1);
        timex::log_line(format!(
            "quarantine REJECT {owner}/{name} ref={ref_name} code={code} rule={rule_id}: {summary}"
        ));
    }

    fn build_land_commit_message(&self, owner: &str, name: &str, c: &Change) -> String {
        let mut msg = format!("{} (#{})\n\nChange-Id: {}", c.title, c.number, c.change_id);
        if c.head_oid.is_empty() {
            return msg;
        }
        let Ok(meta) = self.dp.commit_info(CommitInfoRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: c.head_oid.clone(),
            git_env: Vec::new(),
        }) else {
            return msg;
        };
        for line in meta.body.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("Spawn-")
                && trimmed.contains(": ")
                && !trimmed.contains('\r')
                && !msg.contains(trimmed)
            {
                msg.push('\n');
                msg.push_str(trimmed);
            }
        }
        msg
    }

    fn cleanup_peer_staging_ref(&self, cfg: &RepoConfig, branch: &str) -> bool {
        let dest_ref = format!("refs/heads/graft-sync/{branch}");
        if let Err(err) = self.dp.push_upstream(UpstreamPushRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            upstream_url: cfg.upstream_url.clone(),
            source_ref: String::new(),
            dest_ref: dest_ref.clone(),
            default_branch: branch.to_string(),
            policy: UpstreamPushPolicy::StagingRefDelete {},
        }) {
            timex::log_line(format!(
                "WARN: cleanup staging ref {dest_ref} for {} failed: {err}",
                cfg.full_name()
            ));
            self.count_metric(&cfg.owner, &cfg.name, |m| m.staging_cleanup_failed += 1);
            return false;
        }
        true
    }

    fn stage_peer_ref_for_checks(&self, cfg: &RepoConfig, branch: &str) -> Result<String, String> {
        let source_ref = format!("refs/heads/{branch}");
        let stage_ref = format!("refs/heads/graft-sync/{branch}");
        let req = UpstreamPushRequest {
            owner: cfg.owner.clone(),
            name: cfg.name.clone(),
            upstream_url: cfg.upstream_url.clone(),
            source_ref,
            dest_ref: stage_ref.clone(),
            default_branch: branch.to_string(),
            policy: UpstreamPushPolicy::FeatureBranchOnly {},
        };
        match self.dp.push_upstream(req.clone()) {
            Ok(_) => Ok(stage_ref),
            Err(first_err) => {
                // If an older unrelated staging ref exists on the peer, delete
                // our own staging ref (zero `--force`) and recreate it cleanly.
                let lower = first_err.to_string().to_ascii_lowercase();
                if lower.contains("non-fast-forward")
                    || lower.contains("fetch first")
                    || lower.contains("rejected")
                {
                    let _ = self.cleanup_peer_staging_ref(cfg, branch);
                    self.dp
                        .push_upstream(req)
                        .map(|_| stage_ref)
                        .map_err(|e| e.to_string())
                } else {
                    Err(first_err.to_string())
                }
            }
        }
    }

    fn record_peer_push_failure(
        &self,
        cfg: &RepoConfig,
        mut st: PeerStatus,
        phase: &str,
        error: String,
    ) -> CpResult<PeerStatus> {
        let key = cfg.full_name();
        st.state = match phase {
            "awaiting_checks_failed" | "awaiting_checks_timeout" => PeerSyncState::Failed {},
            _ => PeerSyncState::PendingPush {},
        };
        st.last_error = error;
        st.consecutive_failures = st.consecutive_failures.saturating_add(1);
        {
            let mutation_lock = self.repo_mutation_lock(&cfg.owner, &cfg.name);
            let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.store
                .update_peer_status_and_metrics(&cfg.owner, &cfg.name, st.clone(), |m| {
                    m.peer_reconcile_failed += 1
                })?;
        }
        self.store.emit(
            &key,
            "peer.sync_failed",
            serde_json::json!({
                "error": st.last_error,
                "phase": phase,
                "consecutive_failures": st.consecutive_failures,
            }),
        );
        Ok(st)
    }

    fn inspect_staged_peer_status(&self, cfg: &RepoConfig, local_oid: &str) -> Option<String> {
        let (gh_owner, gh_repo) = github::parse_github_repo(&cfg.upstream_url)?;
        let api_base = self.resolve_github_api_base(cfg);
        let status =
            github::fetch_combined_commit_status(&api_base, &gh_owner, &gh_repo, local_oid)
                .ok()??;
        let failing: Vec<String> = status
            .statuses
            .iter()
            .filter(|s| s.state == "failure" || s.state == "error")
            .map(|s| {
                if s.description.is_empty() {
                    format!("{}={}", s.context, s.state)
                } else {
                    format!("{}={} ({})", s.context, s.state, s.description)
                }
            })
            .collect();
        if !failing.is_empty() {
            return Some(failing.join("; "));
        }
        if status.total_count > 0 && (status.state == "failure" || status.state == "error") {
            return Some(format!("combined commit status={}", status.state));
        }
        None
    }

    fn handle_peer_push_rejected(
        &self,
        cfg: &RepoConfig,
        branch: &str,
        local_oid: &str,
        mut st: PeerStatus,
        err_str: &str,
    ) -> CpResult<PeerStatus> {
        if !is_protected_branch_status_rejection(err_str) {
            return self.record_peer_push_failure(cfg, st, "push", err_str.to_string());
        }
        let key = cfg.full_name();
        let stage_ref = format!("refs/heads/graft-sync/{branch}");
        if st.staged_oid != local_oid {
            if let Err(stage_err) = self.stage_peer_ref_for_checks(cfg, branch) {
                let msg = format!("{err_str}; staging {stage_ref} failed: {stage_err}");
                return self.record_peer_push_failure(cfg, st, "stage_for_checks", msg);
            }
            st.state = PeerSyncState::PendingPush {};
            st.staged_oid = local_oid.to_string();
            st.staged_at = Some(timex::now());
            st.consecutive_failures = 0;
            st.last_error =
                format!("staged on {stage_ref} awaiting required peer checks: {err_str}");
            {
                let mutation_lock = self.repo_mutation_lock(&cfg.owner, &cfg.name);
                let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.store.update_peer_status_and_metrics(
                    &cfg.owner,
                    &cfg.name,
                    st.clone(),
                    |m| m.peer_reconcile_ok += 1,
                )?;
            }
            self.store.emit(
                &key,
                "peer.staged_for_checks",
                serde_json::json!({
                    "local_oid": local_oid,
                    "stage_ref": stage_ref,
                    "branch": branch,
                }),
            );
            return Ok(st);
        }

        // If the external required check already reported failure/error on
        // GitHub, surface immediately instead of waiting out the 90m grace window.
        if let Some(fail_detail) = self.inspect_staged_peer_status(cfg, local_oid) {
            let msg = format!("staged {stage_ref} required check failed: {fail_detail}");
            return self.record_peer_push_failure(cfg, st, "awaiting_checks_failed", msg);
        }

        // Already staged at `local_oid`: stay healthy while external CI runs
        // within the grace window, then surface as unhealthy if stuck/failed.
        let elapsed = st.staged_at.as_ref().map_or(i64::MAX, |t| {
            timex::now().unix_seconds().saturating_sub(t.unix_seconds())
        });
        let msg = format!("staged on {stage_ref} awaiting required peer checks: {err_str}");
        if elapsed <= peer_stage_grace_secs() {
            st.state = PeerSyncState::PendingPush {};
            st.consecutive_failures = 0;
            st.last_error = msg;
            {
                let mutation_lock = self.repo_mutation_lock(&cfg.owner, &cfg.name);
                let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.store.update_peer_status_and_metrics(
                    &cfg.owner,
                    &cfg.name,
                    st.clone(),
                    |_| {},
                )?;
            }
            return Ok(st);
        }
        self.record_peer_push_failure(cfg, st, "awaiting_checks_timeout", msg)
    }

    // -- hooks -------------------------------------------------------------

    /// Adjudicate a Data Plane receive-pack hook.
    pub fn handle_hook(&self, req: HookRequest) -> CpResult<HookResponse> {
        let Some((owner, name)) = req.repo.split_once('/') else {
            return Ok(HookResponse {
                allowed: false,
                messages: vec!["[graft] invalid repo".to_string()],
                results: Vec::new(),
            });
        };
        let owner = owner.to_string();
        let name = name.to_string();
        let resp = match req.kind.as_str() {
            "pre-receive" => self.eval_pre_receive(&owner, &name, &req),
            "proc-receive" => self.eval_proc_receive(&owner, &name, &req),
            "post-receive" => self.eval_post_receive(&owner, &name, &req),
            _ => HookResponse {
                allowed: false,
                messages: vec!["[graft] unknown hook kind".to_string()],
                results: Vec::new(),
            },
        };
        Ok(resp)
    }

    /// Enforce a canonical `lease=<id>` push option (#13 / ADR-015 Link 1).
    ///
    /// No lease option means the push is not lease-fenced and is admitted to
    /// the legacy claim/strict-lease contention path unchanged. When a lease
    /// id is present it must (1) exist for this repo, (2) still be active, and
    /// (3) be held by the server-bound effective principal. Any failure is a
    /// hard reject with an operator-actionable message. Ownership/contention
    /// against *other* holders' leases is evaluated later by
    /// [`Store::check_lease_contention`], which already skips the owner.
    fn validate_push_lease(
        &self,
        owner: &str,
        name: &str,
        lease_id: &str,
        principal: &Principal,
    ) -> Result<(), String> {
        let lease = match self.store.get_lease(owner, name, lease_id) {
            Ok(lease) => lease,
            Err(_) => {
                return Err(format!(
                    "[graft] REJECT lease {lease_id}: no active lease with this id for \
                     {owner}/{name}; acquire a lease via \
                     POST /api/v1/repos/{owner}/{name}/leases before pushing with -o lease={lease_id}"
                ));
            }
        };
        let now = timex::now();
        if !timex::after(&lease.expires_at, &now) {
            return Err(format!(
                "[graft] REJECT lease {lease_id} expired at {}; renew or re-acquire it before pushing",
                lease.expires_at.to_rfc3339_nano_display()
            ));
        }
        if !crate::store::same_holder(&lease.holder, principal) {
            return Err(format!(
                "[graft] REJECT lease {lease_id} holder mismatch: lease is held by \
                 {} (agent={}, session={}), but the authenticated push identity is \
                 {} (agent={}, session={})",
                lease.holder.login,
                lease.holder.agent_id,
                lease.holder.session_id,
                principal.login,
                principal.agent_id,
                principal.session_id
            ));
        }
        Ok(())
    }

    /// Extract and enforce the canonical lease option for a hook request.
    /// Returns `Some(HookResponse)` when the lease must hard-reject the push.
    fn reject_on_invalid_lease(
        &self,
        owner: &str,
        name: &str,
        req: &HookRequest,
        principal: &Principal,
    ) -> Option<HookResponse> {
        let lease_id = lease_id_from_push_options(&req.push_options)?;
        if let Err(message) = self.validate_push_lease(owner, name, &lease_id, principal) {
            return Some(HookResponse {
                allowed: false,
                messages: vec![message],
                results: Vec::new(),
            });
        }
        None
    }

    /// Evaluate lease contention for `paths` under the repo policy. Returns a
    /// hard-reject message when another principal holds a conflicting active
    /// lease and either the repo is `enforce_on_push` or the push carries
    /// `strict-lease=true` (#31). `None` means the push may proceed (callers
    /// still emit warn-only messages in pre-receive).
    fn lease_contention_reject(
        &self,
        cfg: &RepoConfig,
        owner: &str,
        name: &str,
        principal: &Principal,
        paths: &[String],
        push_options: &[String],
    ) -> Option<String> {
        let claim = parse_push_options(push_options)
            .get("claim")
            .cloned()
            .unwrap_or_default();
        let conflicts = self
            .store
            .check_lease_contention(owner, name, &claim, paths, principal)
            .unwrap_or_default();
        if conflicts.is_empty() {
            return None;
        }
        if !cfg.lease_enforcement.enforces() && !strict_lease_enabled(push_options) {
            return None;
        }
        let l = &conflicts[0];
        Some(format!(
            "[graft] REJECT lease conflict: {}:{} is held by {} (agent={}) until {}",
            l.scope_kind.as_str(),
            l.scope_value,
            l.holder.login,
            l.holder.agent_id,
            l.expires_at.to_rfc3339_nano_display()
        ))
    }

    fn eval_pre_receive(&self, owner: &str, name: &str, req: &HookRequest) -> HookResponse {
        let cfg = match self.store.get_repo(owner, name) {
            Ok(cfg) => cfg,
            Err(_) => {
                return HookResponse {
                    allowed: false,
                    messages: vec!["[graft] repository not found".to_string()],
                    results: Vec::new(),
                };
            }
        };
        let opts = parse_push_options(&req.push_options);
        // Identity is server-bound: prefer the DP-forwarded verified
        // principal; never trust the client `actor`/push-option identity.
        let principal = principal_for_hook(req, &opts);
        let principal_role = principal.role.unwrap_or(Role::Write);
        if opts
            .get("change-id")
            .is_some_and(|id| is_reserved_change_id_for_hook(id, principal_role))
        {
            return HookResponse {
                allowed: false,
                messages: vec![
                    "[graft] REJECT: change-id uses a reserved server-managed prefix".to_string(),
                ],
                results: Vec::new(),
            };
        }
        // Canonical lease fence (#13): missing/expired/wrong-holder leases
        // hard-reject before any diff/scan work.
        if let Some(reject) = self.reject_on_invalid_lease(owner, name, req, &principal) {
            return reject;
        }
        // `-o allow-protected=true` is deliberately ignored (#29). Protected
        // paths require a Maintainer+ principal or a one-time exact-head
        // approval token consumed below.
        let approval_token = opts.get("approval").cloned().unwrap_or_default();
        let base_oid = self
            .dp
            .resolve_ref(ResolveRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: format!("refs/heads/{}", cfg.default_branch),
                git_env: req.git_env.clone(),
            })
            .map(|r| r.oid)
            .unwrap_or_default();
        let tp = self.load_trusted_policy(&cfg, &base_oid, &req.git_env);
        // Fail closed on an invalid custom rule rather than silently skipping.
        if compile_custom_rules(&tp.custom_rules).is_err() {
            return HookResponse {
                allowed: false,
                messages: vec!["[graft] REJECT: invalid custom scan rule in policy".to_string()],
                results: Vec::new(),
            };
        }

        let mut msgs: Vec<String> = Vec::new();
        let default_ref = format!("refs/heads/{}", cfg.default_branch);
        for u in &req.updates {
            // Reserved/internal namespaces are never client-pushable (covers
            // deletes too, before the zero-OID skip below).
            if is_hidden_ref(&u.ref_name, &cfg.hide_ref_prefixes)
                || u.ref_name.starts_with("refs/changes/")
                || u.ref_name.starts_with("refs/pull/")
            {
                return HookResponse {
                    allowed: false,
                    messages: vec![format!(
                        "[graft] REJECT {}: reserved or hidden namespace is not client-pushable",
                        u.ref_name
                    )],
                    results: Vec::new(),
                };
            }
            // Ordinary pushes may only create/update branches, tags, or the
            // proc-receive-managed refs/for/* virtual namespace.
            if !(u.ref_name.starts_with("refs/heads/")
                || u.ref_name.starts_with("refs/tags/")
                || u.ref_name.starts_with("refs/for/"))
            {
                return HookResponse {
                    allowed: false,
                    messages: vec![format!(
                        "[graft] REJECT {}: pushes are restricted to refs/heads/*, refs/tags/*, or refs/for/*",
                        u.ref_name
                    )],
                    results: Vec::new(),
                };
            }
            if let Some(target) = u.ref_name.strip_prefix("refs/for/")
                && (target.is_empty() || is_hidden_target_branch(target, &cfg.hide_ref_prefixes))
            {
                return HookResponse {
                    allowed: false,
                    messages: vec![format!(
                        "[graft] REJECT {}: target branch is in a reserved or hidden namespace",
                        u.ref_name
                    )],
                    results: Vec::new(),
                };
            }
            if u.ref_name == default_ref {
                if u.new_oid == ZERO_OID {
                    let verdict = graft_push_rbac_decide_ref_update(
                        push_rbac_role(principal_role),
                        true,
                        true,
                        false,
                    );
                    if verdict != GraftPushRbacRefUpdateVerdict::Allow {
                        return HookResponse {
                            allowed: false,
                            messages: vec![format!(
                                "[graft] REJECT {}: deleting the default branch requires maintainer role",
                                u.ref_name
                            )],
                            results: Vec::new(),
                        };
                    }
                }
                if u.new_oid != ZERO_OID
                    && !u.old_oid.is_empty()
                    && u.old_oid != ZERO_OID
                    && !role_at_least(principal_role, Role::Maintainer)
                {
                    let is_fast_forward = self
                        .dp
                        .diff(DiffRequest {
                            owner: owner.to_string(),
                            name: name.to_string(),
                            base: u.old_oid.clone(),
                            head: u.new_oid.clone(),
                            git_env: req.git_env.clone(),
                            mode: DiffMode::MergeBaseOnly {},
                        })
                        .is_ok_and(|d| d.has_merge_base && d.merge_base == u.old_oid);
                    let verdict = graft_push_rbac_decide_ref_update(
                        push_rbac_role(principal_role),
                        false,
                        false,
                        !is_fast_forward,
                    );
                    if verdict != GraftPushRbacRefUpdateVerdict::Allow {
                        return HookResponse {
                            allowed: false,
                            messages: vec![format!(
                                "[graft] REJECT {}: force-updating the default branch requires maintainer role",
                                u.ref_name
                            )],
                            results: Vec::new(),
                        };
                    }
                }
            }
            if cfg.mode == graft_core::model::RepoModeKind::ShadowReadOnly
                && u.ref_name == default_ref
            {
                return HookResponse {
                    allowed: false,
                    messages: vec![format!(
                        "[graft] REJECT {}: repo is in shadow_read_only mode; push to a feature branch or refs/for/{}",
                        u.ref_name, cfg.default_branch
                    )],
                    results: Vec::new(),
                };
            }
            // #34 ModeShadowWriteThrough: the protected default branch is owned
            // by the upstream; direct pushes are hard rejected. All quarantine
            // checks below still gate every feature branch before any upstream
            // push happens in post-receive.
            if cfg.mode == graft_core::model::RepoModeKind::ShadowWriteThrough
                && u.ref_name == default_ref
            {
                return HookResponse {
                    allowed: false,
                    messages: vec![format!(
                        "[graft] REJECT {}: shadow_write_through forbids direct push to the protected default branch; push a feature branch and it will be forwarded upstream",
                        u.ref_name
                    )],
                    results: Vec::new(),
                };
            }
            if u.new_oid == ZERO_OID {
                continue;
            }
            let diff = match self.dp.diff(DiffRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                base: base_oid.clone(),
                head: u.new_oid.clone(),
                git_env: req.git_env.clone(),
                mode: DiffMode::FallbackTwoDot {},
            }) {
                Ok(d) => d,
                Err(e) => {
                    return HookResponse {
                        allowed: false,
                        messages: vec![format!(
                            "[graft] REJECT {}: diff failed (fail-closed): {e}",
                            u.ref_name
                        )],
                        results: Vec::new(),
                    };
                }
            };
            let touches_protected = !analyze_blast(&tp, &diff.all).protected_paths.is_empty();
            let mut protected_authorized = role_at_least(principal_role, Role::Maintainer);
            if touches_protected && !protected_authorized && !approval_token.is_empty() {
                // Verify + atomically consume the one-time approval bound to
                // this exact (repo, ref, head_oid).
                let tok_hash = hash_token(&approval_token);
                let now_unix = Timestamp::now_utc().unix_seconds();
                match self.store.consume_approval(
                    owner,
                    name,
                    &u.ref_name,
                    &u.new_oid,
                    &tok_hash,
                    now_unix,
                ) {
                    Ok(true) => protected_authorized = true,
                    Ok(false) => {
                        msgs.push(
                            "[graft] approval push-option did not match a live, unconsumed, \
                             unexpired approval for this exact ref/head"
                                .to_string(),
                        );
                    }
                    Err(e) => {
                        return HookResponse {
                            allowed: false,
                            messages: vec![format!("[graft] approval store error: {e}")],
                            results: Vec::new(),
                        };
                    }
                }
            }
            let path_verdict = evaluate_path_policy(&tp, &diff.all, protected_authorized);
            if path_verdict.kind == graft_core::model::PolicyVerdictKind::Reject {
                self.record_quarantine_reject(
                    owner,
                    name,
                    &u.ref_name,
                    &path_verdict.code,
                    &path_verdict.rule_id,
                    &path_verdict.summary,
                );
                return HookResponse {
                    allowed: false,
                    messages: vec![format!(
                        "[graft] REJECT ({} / {}): {}",
                        path_verdict.code, path_verdict.rule_id, path_verdict.summary
                    )],
                    results: Vec::new(),
                };
            }
            // Strict schema validation whenever a push adds/modifies `.graft/policy.json` (#33).
            if diff.all.iter().any(|p| p == ".graft/policy.json")
                && !diff.deleted.iter().any(|p| p == ".graft/policy.json")
            {
                match self.dp.read_blob(ReadBlobRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    rev: u.new_oid.clone(),
                    path: ".graft/policy.json".to_string(),
                    git_env: req.git_env.clone(),
                }) {
                    Ok(blob) if blob.found => {
                        if let Err(err) = parse_policy_file_strict(&blob.content) {
                            let summary = format!(".graft/policy.json rejected: {err}");
                            self.record_quarantine_reject(
                                owner,
                                name,
                                &u.ref_name,
                                "invalid_policy",
                                "strict-policy-schema",
                                &summary,
                            );
                            return HookResponse {
                                allowed: false,
                                messages: vec![format!(
                                    "[graft] REJECT (invalid_policy / strict-policy-schema): {summary}"
                                )],
                                results: Vec::new(),
                            };
                        }
                    }
                    Ok(_) => {}
                    Err(e) => {
                        let summary = format!("failed reading .graft/policy.json: {e}");
                        return HookResponse {
                            allowed: false,
                            messages: vec![format!(
                                "[graft] REJECT (invalid_policy / strict-policy-schema): {summary}"
                            )],
                            results: Vec::new(),
                        };
                    }
                }
            }
            let diff_base = if diff.has_merge_base && !diff.merge_base.is_empty() {
                diff.merge_base.clone()
            } else {
                base_oid.clone()
            };
            let scan = self.dp.scan_quarantine(ScanRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                base_oid: diff_base,
                head_oid: u.new_oid.clone(),
                privacy_literals: tp.privacy_literals.clone(),
                reject_ai_trailer: tp.reject_ai_trailer,
                git_env: req.git_env.clone(),
                max_blob_bytes: tp.max_blob_bytes,
                max_scan_bytes: tp.max_scan_bytes,
                custom_rules: tp.custom_rules.clone(),
                scan_exclude_globs: tp.scan_exclude_globs.clone(),
            });
            match scan {
                Ok(s) if !s.allowed => {
                    self.record_quarantine_reject(
                        owner,
                        name,
                        &u.ref_name,
                        &s.code,
                        &s.rule_id,
                        &s.summary,
                    );
                    return HookResponse {
                        allowed: false,
                        messages: vec![format!(
                            "[graft] REJECT ({} / {}): {}",
                            s.code, s.rule_id, s.summary
                        )],
                        results: Vec::new(),
                    };
                }
                Err(e) => {
                    return HookResponse {
                        allowed: false,
                        messages: vec![format!("[graft] quarantine scan error: {e}")],
                        results: Vec::new(),
                    };
                }
                _ => {}
            }
            for w in &path_verdict.warnings {
                msgs.push(format!("[graft] WARN: {w}"));
            }
            let claim = opts.get("claim").cloned().unwrap_or_default();
            let conflicts = self
                .store
                .check_lease_contention(owner, name, &claim, &diff.all, &principal)
                .unwrap_or_default();
            // Hard rejection is triggered by an explicit strict-lease option OR
            // by the repository-level enforce_on_push policy (#31).
            let hard_enforce =
                cfg.lease_enforcement.enforces() || strict_lease_enabled(&req.push_options);
            for l in conflicts {
                if hard_enforce {
                    return HookResponse {
                        allowed: false,
                        messages: vec![format!(
                            "[graft] REJECT lease conflict: {}:{} is held by {} (agent={}) until {}",
                            l.scope_kind.as_str(),
                            l.scope_value,
                            l.holder.login,
                            l.holder.agent_id,
                            l.expires_at.to_rfc3339_nano_display()
                        )],
                        results: Vec::new(),
                    };
                }
                msgs.push(format!(
                    "[graft] WARN lease overlap: {}:{} held by {} (agent={})",
                    l.scope_kind.as_str(),
                    l.scope_value,
                    l.holder.login,
                    l.holder.agent_id
                ));
            }
            if let Ok(active) = self.store.list_active_changes(owner, name) {
                let pushed: StringSet = diff.all.iter().cloned().collect();
                for ex in active {
                    if ex.source_ref == u.ref_name {
                        continue;
                    }
                    let shared: Vec<&String> = ex
                        .touched_paths
                        .iter()
                        .filter(|p| pushed.contains(*p))
                        .collect();
                    if !shared.is_empty() {
                        let joined = shared
                            .iter()
                            .map(|s| s.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        msgs.push(format!(
                            "[graft] RADAR overlap with #{} ({}): {joined}",
                            ex.number, ex.title
                        ));
                    }
                }
            }
        }
        HookResponse {
            allowed: true,
            messages: msgs,
            results: Vec::new(),
        }
    }

    fn eval_proc_receive(&self, owner: &str, name: &str, req: &HookRequest) -> HookResponse {
        let opts = parse_push_options(&req.push_options);
        let principal = principal_for_hook(req, &opts);
        let principal_role = principal.role.unwrap_or(Role::Write);
        if let Some(reject) = self.reject_on_invalid_lease(owner, name, req, &principal) {
            return reject;
        }
        let cfg = match self.store.get_repo(owner, name) {
            Ok(cfg) => cfg,
            Err(_) => {
                return HookResponse {
                    allowed: false,
                    messages: vec!["[graft] repository not found".to_string()],
                    results: Vec::new(),
                };
            }
        };
        let mutation_lock = self.repo_mutation_lock(owner, name);
        let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut msgs: Vec<String> = Vec::new();
        let mut results: Vec<HookRefResult> = Vec::new();

        for u in &req.updates {
            if opts
                .get("change-id")
                .is_some_and(|id| is_reserved_change_id_for_hook(id, principal_role))
            {
                results.push(HookRefResult {
                    ref_name: u.ref_name.clone(),
                    ok: false,
                    actual_ref: String::new(),
                    new_oid: String::new(),
                    reason: "reserved change-id namespace is server-managed".to_string(),
                });
                continue;
            }
            let Some(target) = u.ref_name.strip_prefix("refs/for/") else {
                results.push(HookRefResult {
                    ref_name: u.ref_name.clone(),
                    ok: false,
                    actual_ref: String::new(),
                    new_oid: String::new(),
                    reason: "unsupported virtual ref".to_string(),
                });
                continue;
            };
            if target.is_empty() {
                results.push(HookRefResult {
                    ref_name: u.ref_name.clone(),
                    ok: false,
                    actual_ref: String::new(),
                    new_oid: String::new(),
                    reason: "unsupported virtual ref".to_string(),
                });
                continue;
            }
            if is_hidden_target_branch(target, &cfg.hide_ref_prefixes) {
                results.push(HookRefResult {
                    ref_name: u.ref_name.clone(),
                    ok: false,
                    actual_ref: String::new(),
                    new_oid: String::new(),
                    reason: "target branch is in a reserved or hidden namespace".to_string(),
                });
                continue;
            }
            let base_res = match self.dp.resolve_ref(ResolveRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                rev: format!("refs/heads/{target}"),
                git_env: req.git_env.clone(),
            }) {
                Ok(r) => r,
                Err(e) => {
                    results.push(HookRefResult {
                        ref_name: u.ref_name.clone(),
                        ok: false,
                        actual_ref: String::new(),
                        new_oid: String::new(),
                        reason: e.to_string(),
                    });
                    continue;
                }
            };
            let base_oid = base_res.oid.clone();
            let base_found = base_res.found;
            let diff = match self.dp.diff(DiffRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                base: base_oid.clone(),
                head: u.new_oid.clone(),
                git_env: req.git_env.clone(),
                mode: DiffMode::FallbackTwoDot {},
            }) {
                Ok(d) => d,
                Err(e) => {
                    results.push(HookRefResult {
                        ref_name: u.ref_name.clone(),
                        ok: false,
                        actual_ref: String::new(),
                        new_oid: String::new(),
                        reason: format!("diff failed (fail-closed): {e}"),
                    });
                    continue;
                }
            };
            if let Some(reason) = self.lease_contention_reject(
                &cfg,
                owner,
                name,
                &principal,
                &diff.all,
                &req.push_options,
            ) {
                results.push(HookRefResult {
                    ref_name: u.ref_name.clone(),
                    ok: false,
                    actual_ref: String::new(),
                    new_oid: String::new(),
                    reason,
                });
                continue;
            }
            let meta = self
                .dp
                .commit_info(CommitInfoRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    rev: u.new_oid.clone(),
                    git_env: req.git_env.clone(),
                })
                .ok();
            let mut title = opts.get("title").cloned().unwrap_or_default();
            if title.is_empty()
                && let Some(m) = &meta
            {
                title = m.subject.clone();
            }
            if title.is_empty() {
                title = format!("change for {target}");
            }
            let mut change_id = opts.get("change-id").cloned().unwrap_or_default();
            if change_id.is_empty()
                && let Some(m) = &meta
            {
                change_id = extract_trailer(&m.body, "Change-Id:");
            }
            if is_reserved_change_id_for_hook(&change_id, principal_role) {
                results.push(HookRefResult {
                    ref_name: u.ref_name.clone(),
                    ok: false,
                    actual_ref: String::new(),
                    new_oid: String::new(),
                    reason: format!("reserved change-id {change_id:?} is server-managed"),
                });
                continue;
            }
            let c = Change {
                change_id,
                title,
                target_branch: target.to_string(),
                head_oid: u.new_oid.clone(),
                state: ChangeStateKind::Queued,
                author: principal.clone(),
                claim_issue: opts.get("claim").cloned().unwrap_or_default(),
                updated_at: timex::now(),
                ..zero_change()
            };
            let tp = self.load_trusted_policy(&cfg, &base_oid, &req.git_env);
            let evaluated = match self.finalize_evaluated_change(
                EvalPrefetch {
                    owner,
                    name,
                    git_env: &req.git_env,
                    target,
                    base_found,
                    base_oid: &base_oid,
                    diff: Some(&diff),
                    tp: &tp,
                },
                c,
            ) {
                Ok(v) => v,
                Err(e) => {
                    results.push(HookRefResult {
                        ref_name: u.ref_name.clone(),
                        ok: false,
                        actual_ref: String::new(),
                        new_oid: String::new(),
                        reason: e.to_string(),
                    });
                    continue;
                }
            };
            let mutation_auth = hook_change_mutation_auth(&principal);
            let (saved, prior) = match self.store.upsert_change_authorized_with(
                owner,
                name,
                evaluated,
                &mutation_auth,
                |c| {
                    c.source_ref = format!("refs/changes/{}/head", c.number);
                },
            ) {
                Ok(v) => v,
                Err(e) => {
                    results.push(HookRefResult {
                        ref_name: u.ref_name.clone(),
                        ok: false,
                        actual_ref: String::new(),
                        new_oid: String::new(),
                        reason: e.to_string(),
                    });
                    continue;
                }
            };
            let mut saved = saved;
            let actual_ref = format!("refs/changes/{}/head", saved.number);
            // Serialize epoch assignment + DP apply per repo so concurrent
            // pushes cannot apply monotonic epochs out of order and trip the
            // DP stale-epoch fence (#44 24-way storm). Use ZERO_OID only for a
            // genuinely new virtual ref; updates CAS against the live ref.
            let expected_old_oid = if prior.is_some() {
                self.dp
                    .resolve_ref(ResolveRefRequest {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        rev: actual_ref.clone(),
                        git_env: req.git_env.clone(),
                    })
                    .ok()
                    .filter(|r| r.found && !r.oid.is_empty())
                    .map_or_else(|| ZERO_OID.to_string(), |r| r.oid)
            } else {
                ZERO_OID.to_string()
            };
            let apply_result: Result<(), RpcError> = self.run_fenced_epoch(owner, name, |epoch| {
                self.dp.update_ref(UpdateRefRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    r#ref: actual_ref.clone(),
                    new_oid: u.new_oid.clone(),
                    expected_old_oid: expected_old_oid.clone(),
                    fencing_epoch: epoch,
                })
            });
            if let Err(e) = apply_result {
                // Never leave an orphan `Queued` change behind when the
                // virtual ref could not be applied: restore the prior record
                // or delete the freshly inserted one.
                let rollback = match prior {
                    Some(prev) => self.store.upsert_change(owner, name, prev).map(|_| ()),
                    None => self
                        .store
                        .delete_change(owner, name, saved.number)
                        .map(|_| ()),
                };
                if let Err(rb_err) = rollback {
                    timex::log_line(format!(
                        "WARN: rollback of queued change #{} for {owner}/{name} failed: {rb_err}",
                        saved.number
                    ));
                }
                results.push(HookRefResult {
                    ref_name: u.ref_name.clone(),
                    ok: false,
                    actual_ref: String::new(),
                    new_oid: String::new(),
                    reason: e.to_string(),
                });
                continue;
            }
            // Accepted update: the change is queued and the virtual ref is
            // applied. Count it durably exactly once per accepted update.
            self.count_metric(owner, name, |m| m.changes_queued += 1);
            let train = self.simulate_train(owner, name).ok();
            let mut train_info = "unscheduled".to_string();
            if let Some(train) = train {
                for entry in &train.entries {
                    if entry.change_number == saved.number {
                        train_info =
                            format!("status={} pos={}", entry.status.as_str(), entry.position);
                        saved.train_position = entry.position;
                        saved.speculative_tree_oid = entry.cumulative_tree_oid.clone();
                        let _ = self.store.upsert_change(owner, name, saved.clone());
                        break;
                    }
                }
            }
            msgs.push(format!(
                "[graft] queued #{} ({}) -> {} | merge={} | train=({}) | modules={:?}",
                saved.number,
                saved.change_id,
                actual_ref,
                saved.mergeability.kind.as_str(),
                train_info,
                saved.blast_modules
            ));
            results.push(HookRefResult {
                ref_name: u.ref_name.clone(),
                ok: true,
                actual_ref,
                new_oid: u.new_oid.clone(),
                reason: String::new(),
            });
        }
        HookResponse {
            allowed: true,
            messages: msgs,
            results,
        }
    }

    fn eval_post_receive(&self, owner: &str, name: &str, req: &HookRequest) -> HookResponse {
        let cfg = match self.store.get_repo(owner, name) {
            Ok(cfg) => cfg,
            Err(_) => {
                return HookResponse {
                    allowed: true,
                    messages: Vec::new(),
                    results: Vec::new(),
                };
            }
        };
        let opts = parse_push_options(&req.push_options);
        let principal = principal_for_hook(req, &opts);
        let principal_role = principal.role.unwrap_or(Role::Write);
        let mutation_auth = hook_change_mutation_auth(&principal);
        let mut msgs: Vec<String> = Vec::new();
        for u in &req.updates {
            if u.new_oid == ZERO_OID {
                continue;
            }
            if u.ref_name == format!("refs/heads/{}", cfg.default_branch) {
                self.queue_peer_push(&cfg, &u.new_oid);
                continue;
            }
            if !u.ref_name.starts_with("refs/heads/") {
                continue;
            }
            let meta = self
                .dp
                .commit_info(CommitInfoRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    rev: u.new_oid.clone(),
                    git_env: req.git_env.clone(),
                })
                .ok();
            let mut title = opts.get("title").cloned().unwrap_or_default();
            if title.is_empty()
                && let Some(m) = &meta
            {
                title = m.subject.clone();
            }
            let change_id = opts.get("change-id").cloned().unwrap_or_default();
            if is_reserved_change_id_for_hook(&change_id, principal_role)
                || meta.as_ref().is_some_and(|m| {
                    is_reserved_change_id_for_hook(
                        &extract_trailer(&m.body, "Change-Id:"),
                        principal_role,
                    )
                })
            {
                msgs.push(
                    "[graft] change rejected: reserved change-id namespace is server-managed"
                        .to_string(),
                );
                continue;
            }
            let c = Change {
                change_id,
                title,
                source_ref: u.ref_name.clone(),
                target_branch: cfg.default_branch.clone(),
                head_oid: u.new_oid.clone(),
                state: ChangeStateKind::Open,
                author: principal.clone(),
                claim_issue: opts.get("claim").cloned().unwrap_or_default(),
                updated_at: timex::now(),
                ..zero_change()
            };
            let (evaluated, _) = match self.evaluate_change(owner, name, &req.git_env, c) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let upserted = {
                let mutation_lock = self.repo_mutation_lock(owner, name);
                let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.store
                    .upsert_change_authorized(owner, name, evaluated, &mutation_auth)
            };
            let (mut saved, _) = match upserted {
                Ok(v) => v,
                Err(e) => {
                    msgs.push(format!("[graft] change update rejected: {e}"));
                    continue;
                }
            };
            msgs.push(format!(
                "[graft] change #{} ({}) synced | merge={} | files={} | modules={:?}",
                saved.number,
                saved.change_id,
                saved.mergeability.kind.as_str(),
                saved.touched_paths.len(),
                saved.blast_modules
            ));

            // #34 Phase 1 ModeShadowWriteThrough: forward every accepted
            // non-default feature branch to the upstream and sync the GitHub PR.
            // The mutation lock is intentionally NOT held across this WAN I/O.
            if cfg.mode == graft_core::model::RepoModeKind::ShadowWriteThrough
                && u.ref_name.starts_with("refs/heads/")
            {
                self.write_through_feature(owner, name, &cfg, &mut saved, &u.ref_name, &mut msgs);
            }
        }
        HookResponse {
            allowed: true,
            messages: msgs,
            results: Vec::new(),
        }
    }

    /// #34 push one accepted feature branch upstream and upsert its GitHub PR.
    ///
    /// All errors are surfaced as sideband messages; the Graft push itself has
    /// already been accepted and is idempotent on retry.
    fn write_through_feature(
        &self,
        owner: &str,
        name: &str,
        cfg: &RepoConfig,
        saved: &mut Change,
        ref_name: &str,
        msgs: &mut Vec<String>,
    ) {
        let branch = ref_name
            .strip_prefix("refs/heads/")
            .unwrap_or(ref_name)
            .to_string();

        // Radar overlap warnings against other active changes.
        if let Ok(active) = self.store.list_active_changes(owner, name) {
            let pushed: HashSet<&String> = saved.touched_paths.iter().collect();
            for ex in &active {
                if !matches!(ex.state, ChangeStateKind::Open | ChangeStateKind::Queued)
                    || ex.number == saved.number
                    || ex.source_ref == ref_name
                {
                    continue;
                }
                let shared: Vec<&String> = ex
                    .touched_paths
                    .iter()
                    .filter(|p| pushed.contains(p))
                    .collect();
                if !shared.is_empty() {
                    let joined = shared
                        .iter()
                        .map(|s| s.as_str())
                        .collect::<Vec<_>>()
                        .join(", ");
                    msgs.push(format!(
                        "[graft] RADAR overlap with #{} ({}): {joined}",
                        ex.number, ex.title
                    ));
                }
            }
        }

        let push = self.dp.push_upstream(UpstreamPushRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            upstream_url: cfg.upstream_url.clone(),
            source_ref: ref_name.to_string(),
            dest_ref: ref_name.to_string(),
            default_branch: cfg.default_branch.clone(),
            policy: graft_core::wire::UpstreamPushPolicy::FeatureBranchOnly {},
        });
        match push {
            Ok(resp) => {
                msgs.push(format!("[graft] upstream pushed: {branch}"));
                if !resp.message.trim().is_empty() {
                    for line in resp.message.lines().take(6) {
                        if !line.trim().is_empty() {
                            msgs.push(format!("[graft] upstream: {}", line.trim()));
                        }
                    }
                }
            }
            Err(e) => {
                msgs.push(format!("[graft] ERROR upstream push failed: {e}"));
                return;
            }
        }

        let slug = if !cfg.github_repo.is_empty() {
            Some(cfg.github_repo.clone())
        } else {
            github::parse_github_repo(&cfg.upstream_url).map(|(o, r)| format!("{o}/{r}"))
        };
        let Some(slug) = slug else {
            return;
        };
        let Some((gh_owner, gh_repo)) = slug.split_once('/') else {
            return;
        };
        let api_base = self.resolve_github_api_base(cfg);
        let token = github::github_token();
        let title = if saved.title.is_empty() {
            format!("{branch} (#{})", saved.number)
        } else {
            saved.title.clone()
        };
        let body = format!(
            "Synced by graft shadow_write_through from {owner}/{name} change #{}\n\nHead: `{}`",
            saved.number, saved.head_oid
        );
        match github::upsert_pull_request(&github::UpsertPrRequest {
            api_base: &api_base,
            auth_token: &token,
            owner: gh_owner,
            repo: gh_repo,
            head_branch: &branch,
            base_branch: &cfg.default_branch,
            title: &title,
            body: &body,
        }) {
            Ok(pr) => {
                if !pr.html_url.is_empty() {
                    saved.upstream_url = pr.html_url.clone();
                }
                if pr.number > 0 {
                    saved.upstream_pr_number = pr.number;
                }
                saved.updated_at = timex::now();
                let _ = self.store.upsert_change(owner, name, saved.clone());
                if !pr.html_url.is_empty() {
                    msgs.push(format!("[graft] upstream PR: {}", pr.html_url));
                }
            }
            Err(e) => {
                msgs.push(format!("[graft] WARNING github PR sync failed: {e}"));
            }
        }
    }

    // -- shadow sync -------------------------------------------------------

    /// Coordinate GitHub PR metadata, filtered DP fetch, radar and train.
    pub fn shadow_sync(
        &self,
        owner: &str,
        name: &str,
        opts: ShadowSyncOptions,
    ) -> CpResult<ShadowStatus> {
        let sync_start = std::time::Instant::now();
        // Phase 1 (lock-free): validate repo/options and do GitHub network
        // I/O before taking per-repo mutation/shadow locks, so slow upstream
        // requests never serialize local state mutations.
        let cfg_pre = self.store.get_repo(owner, name)?;
        if cfg_pre.upstream_url.is_empty() {
            return Err(CpError::invalid(format!(
                "repo {} has no upstream_url configured",
                cfg_pre.full_name()
            )));
        }
        let mut opts = opts;
        if opts.max_prs <= 0 {
            opts.max_prs = 25;
        } else {
            opts.max_prs = opts.max_prs.clamp(1, 200);
        }

        if !cfg_pre.github_repo.is_empty()
            && !graft_core::model::is_valid_github_repo_slug(&cfg_pre.github_repo)
        {
            return Err(CpError::invalid(
                "github_repo must be a valid owner/repo slug ([A-Za-z0-9._-] segments, no '..')",
            ));
        }
        if !opts.github_repo.is_empty()
            && !graft_core::model::is_valid_github_repo_slug(&opts.github_repo)
        {
            return Err(CpError::invalid(
                "github_repo must be a valid owner/repo slug ([A-Za-z0-9._-] segments, no '..')",
            ));
        }
        let mut gh_owner = String::new();
        let mut gh_repo = String::new();
        let mut is_github = false;
        let configured_slug = if !opts.github_repo.is_empty() {
            opts.github_repo.as_str()
        } else {
            cfg_pre.github_repo.as_str()
        };
        if !configured_slug.is_empty() {
            if let Some((o, r)) = configured_slug.split_once('/')
                && !o.is_empty()
                && !r.is_empty()
            {
                gh_owner = o.to_string();
                gh_repo = r.to_string();
                is_github = true;
            }
        } else if let Some((o, r)) = github::parse_github_repo(&cfg_pre.upstream_url) {
            gh_owner = o;
            gh_repo = r;
            is_github = true;
        }

        let mut prs: Vec<GithubPR> = Vec::new();
        let mut pr_nums: Vec<i64> = Vec::new();
        let mut etag_hit = false;
        if is_github && opts.github_api == GitHubApiMode::Enabled {
            match self.fetch_github_open_prs(
                &gh_owner,
                &gh_repo,
                opts.max_prs,
                &cfg_pre.github_api_base,
            ) {
                Ok((fetched, hit)) => {
                    prs = fetched;
                    etag_hit = hit;
                }
                Err(e) => {
                    let lock = self.repo_shadow_lock(&format!("{owner}/{name}"));
                    let _guard = lock.lock().expect("shadow lock poisoned");
                    return Err(self.record_shadow_err(owner, name, &cfg_pre, e));
                }
            }
            for pr in &prs {
                pr_nums.push(pr.number);
            }
        }

        // Phase 2: `shadow_lock` serializes per-repo sync; WAN DP/GitHub I/O
        // runs without `mutation_lock`, which is taken only around the local
        // store snapshot commits. Hierarchy: shadow -> mutation -> epoch.
        let lock = self.repo_shadow_lock(&format!("{owner}/{name}"));
        let _guard = lock.lock().expect("shadow lock poisoned");
        let cfg = self.store.get_repo(owner, name)?;
        if cfg.upstream_url.is_empty() {
            return Err(CpError::invalid(format!(
                "repo {} has no upstream_url configured",
                cfg.full_name()
            )));
        }

        let fetched = match self.run_fenced_epoch(owner, name, |epoch| {
            self.dp.shadow_fetch(ShadowFetchRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                upstream_url: cfg.upstream_url.clone(),
                default_branch: cfg.default_branch.clone(),
                hide_ref_prefixes: cfg.hide_ref_prefixes.clone(),
                shallow_depth: opts.shallow_depth,
                fetch_all_kept: opts.fetch_all_kept == FetchAllKept::On,
                pr_numbers: pr_nums.clone(),
                targeted_refspecs: Vec::new(),
                fencing_epoch: epoch,
            })
        }) {
            Ok(f) => f,
            Err(e) => return Err(self.record_shadow_err(owner, name, &cfg, CpError::Rpc(e))),
        };

        let mut evicted_open_prs_out: HashSet<i64> = HashSet::new();
        if is_github && opts.github_api == GitHubApiMode::Enabled {
            let open_nums: HashSet<i64> = prs.iter().map(|p| p.number).collect();
            let view = self
                .store
                .github_sync_view(owner, name, &open_nums)
                .unwrap_or_else(|_| crate::store::GithubSyncView {
                    existing_by_change_id: HashMap::new(),
                    existing_by_num: HashMap::new(),
                    occupied_numbers: HashSet::new(),
                });
            let existing_by_change_id = view.existing_by_change_id;
            let existing_by_num = view.existing_by_num;
            let occupied_numbers = view.occupied_numbers;
            // PR numbers that are free to be used directly as server change
            // numbers; colliding PR numbers fall back to a non-colliding slot.
            let preferred_pr_numbers: HashSet<i64> = prs
                .iter()
                .filter(|pr| {
                    let cid = format!("gh-pr-{}", pr.number);
                    !existing_by_change_id.contains_key(&cid)
                        && pr.number > 0
                        && !occupied_numbers.contains(&pr.number)
                })
                .map(|pr| pr.number)
                .collect();
            let mut assigned_numbers: HashSet<i64> = HashSet::new();
            let tp = self.load_trusted_policy(&cfg, &fetched.base_oid, &[]);

            let mut upserts: Vec<Change> = Vec::with_capacity(prs.len());
            let mut eval_indices: Vec<usize> = Vec::new();
            let mut merge_jobs: Vec<MergeTreeJob> = Vec::new();
            let mut target_base_cache: HashMap<String, Option<String>> = HashMap::new();
            let mut diff_jobs: Vec<(usize, String, String)> = Vec::new();
            let base_ready = !fetched.base_oid.is_empty() && fetched.base_oid != ZERO_OID;

            for pr in &prs {
                let change_id = format!("gh-pr-{}", pr.number);
                // Skip terminal synced PR changes (Merged, or Closed with
                // GitHub provenance); a local Closed row without upstream
                // provenance must not suppress mirroring the upstream PR.
                if let Some(existing) = existing_by_change_id.get(&change_id)
                    && (existing.state == ChangeStateKind::Merged
                        || (existing.state == ChangeStateKind::Closed
                            && (!existing.upstream_url.is_empty()
                                || existing.upstream_pr_number > 0)))
                {
                    continue;
                }
                let head_oid = fetched
                    .pr_heads
                    .get(&pr.number)
                    .cloned()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| pr.head.sha.clone());
                let target_branch = if pr.base.ref_name.is_empty() {
                    cfg.default_branch.clone()
                } else {
                    pr.base.ref_name.clone()
                };
                // Incremental reuse: match strictly by the gh-pr-* change_id
                // namespace, never by a colliding server change number.
                if let Some(prev) = existing_by_change_id.get(&change_id)
                    && prev.state == ChangeStateKind::Open
                    && base_ready
                    && prev.target_branch == cfg.default_branch
                    && prev.base_oid == fetched.base_oid
                    && prev.head_oid == head_oid
                    && prev.target_branch == target_branch
                    && prev.mergeability.kind != MergeabilityKind::Unchecked
                    && prev.mergeability.base_oid == fetched.base_oid
                    && prev.mergeability.head_oid == head_oid
                {
                    let mut reused = prev.clone();
                    reused.title = pr.title.clone();
                    reused.source_ref = format!("refs/heads/{}", pr.head.ref_name);
                    reused.draft = pr.draft;
                    reused.author = Principal {
                        kind: PrincipalKind::Human,
                        login: pr.user.login.clone(),
                        ..zero_principal()
                    };
                    reused.upstream_url = pr.html_url.clone();
                    reused.updated_at = pr.updated_at.clone();
                    upserts.push(reused);
                    continue;
                }

                // Prefer the PR number when free, but never clobber a local
                // change occupying that number: colliding PRs get a fresh
                // non-colliding slot above every existing/preferred number.
                let number = if preferred_pr_numbers.contains(&pr.number)
                    && !assigned_numbers.contains(&pr.number)
                {
                    assigned_numbers.insert(pr.number);
                    pr.number
                } else {
                    let start = occupied_numbers
                        .iter()
                        .chain(preferred_pr_numbers.iter())
                        .chain(assigned_numbers.iter())
                        .copied()
                        .max()
                        .unwrap_or(0)
                        .saturating_add(1)
                        .max(1);
                    let mut candidate = start;
                    while occupied_numbers.contains(&candidate)
                        || preferred_pr_numbers.contains(&candidate)
                        || assigned_numbers.contains(&candidate)
                    {
                        candidate = candidate.saturating_add(1);
                    }
                    assigned_numbers.insert(candidate);
                    candidate
                };
                let target_base_oid = if target_branch == cfg.default_branch {
                    base_ready.then(|| fetched.base_oid.clone())
                } else {
                    target_base_cache
                        .entry(target_branch.clone())
                        .or_insert_with(|| {
                            if is_hidden_target_branch(&target_branch, &cfg.hide_ref_prefixes) {
                                return None;
                            }
                            self.dp
                                .resolve_ref(ResolveRefRequest {
                                    owner: owner.to_string(),
                                    name: name.to_string(),
                                    rev: format!("refs/heads/{target_branch}"),
                                    git_env: Vec::new(),
                                })
                                .ok()
                                .filter(|r| r.found && !r.oid.is_empty() && r.oid != ZERO_OID)
                                .map(|r| r.oid)
                        })
                        .clone()
                };
                let mut c = Change {
                    number,
                    change_id,
                    title: pr.title.clone(),
                    source_ref: format!("refs/heads/{}", pr.head.ref_name),
                    target_branch: target_branch.clone(),
                    base_oid: target_base_oid.clone().unwrap_or_default(),
                    head_oid: head_oid.clone(),
                    state: ChangeStateKind::Open,
                    draft: pr.draft,
                    author: Principal {
                        kind: PrincipalKind::Human,
                        login: pr.user.login.clone(),
                        ..zero_principal()
                    },
                    upstream_url: pr.html_url.clone(),
                    updated_at: pr.updated_at.clone(),
                    ..zero_change()
                };
                if head_oid.is_empty() || head_oid == ZERO_OID {
                    c.mergeability = Mergeability {
                        kind: MergeabilityKind::Unchecked,
                        base_oid: c.base_oid.clone(),
                        reason: "missing head commit".to_string(),
                        ..zero_mergeability()
                    };
                } else if let Some(resolved_base) = target_base_oid {
                    diff_jobs.push((upserts.len(), resolved_base, head_oid));
                } else {
                    c.mergeability = Mergeability {
                        kind: MergeabilityKind::Unchecked,
                        head_oid,
                        reason: format!("target branch {target_branch} does not exist"),
                        ..zero_mergeability()
                    };
                }
                upserts.push(c);
            }

            if !diff_jobs.is_empty() {
                let diffs = self.run_shadow_diffs(owner, name, &diff_jobs);
                for ((idx, resolved_base, head_oid), diff_opt) in diff_jobs.into_iter().zip(diffs) {
                    if let Some(diff) = diff_opt
                        && diff.has_merge_base
                    {
                        apply_diff_blast(&tp, &mut upserts[idx], &diff.all, &diff.deleted);
                        eval_indices.push(idx);
                        merge_jobs.push(MergeTreeJob {
                            merge_base: String::new(),
                            tree_a: resolved_base,
                            tree_b: head_oid,
                            resolutions: Vec::new(),
                        });
                    } else {
                        upserts[idx].mergeability = Mergeability {
                            kind: MergeabilityKind::Unchecked,
                            base_oid: resolved_base,
                            head_oid,
                            reason: "no common merge-base in local history (shallow or unrelated)"
                                .to_string(),
                            ..zero_mergeability()
                        };
                    }
                }
            }

            if !merge_jobs.is_empty() {
                match self.dp.batch_merge_tree(BatchMergeTreeRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    git_env: Vec::new(),
                    jobs: merge_jobs,
                }) {
                    Ok(batch) => {
                        for (k, idx) in eval_indices.iter().enumerate() {
                            let c = &mut upserts[*idx];
                            if let Some(mr) = batch.results.get(k)
                                && mr.error.is_empty()
                            {
                                if mr.clean {
                                    c.mergeability = Mergeability {
                                        kind: MergeabilityKind::Clean,
                                        base_oid: c.base_oid.clone(),
                                        head_oid: c.head_oid.clone(),
                                        result_tree_oid: mr.tree_oid.clone(),
                                        ..zero_mergeability()
                                    };
                                } else {
                                    let mechanical = is_mechanical_only(&tp, &mr.conflict_paths);
                                    c.mergeability = Mergeability {
                                        kind: MergeabilityKind::Conflict,
                                        base_oid: c.base_oid.clone(),
                                        head_oid: c.head_oid.clone(),
                                        result_tree_oid: mr.tree_oid.clone(),
                                        conflict_paths: mr.conflict_paths.clone(),
                                        mechanical_only: mechanical,
                                        reason: String::new(),
                                    };
                                }
                            } else {
                                let reason = batch
                                    .results
                                    .get(k)
                                    .map(|r| r.error.clone())
                                    .unwrap_or_default();
                                c.mergeability = Mergeability {
                                    kind: MergeabilityKind::Unchecked,
                                    base_oid: c.base_oid.clone(),
                                    head_oid: c.head_oid.clone(),
                                    reason,
                                    ..zero_mergeability()
                                };
                            }
                        }
                    }
                    Err(e) => {
                        let reason = e.to_string();
                        for idx in eval_indices {
                            let c = &mut upserts[idx];
                            c.mergeability = Mergeability {
                                kind: MergeabilityKind::Unchecked,
                                base_oid: c.base_oid.clone(),
                                head_oid: c.head_oid.clone(),
                                reason: reason.clone(),
                                ..zero_mergeability()
                            };
                        }
                    }
                }
            }

            let reconciled = self.reconcile_disappeared_prs(
                &gh_owner,
                &gh_repo,
                &cfg.github_api_base,
                &existing_by_num,
                &open_nums,
                &mut upserts,
            );
            let sync_res = {
                let mutation_lock = self.repo_mutation_lock(owner, name);
                let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.store.sync_changes_batch_github(
                    owner,
                    name,
                    upserts,
                    Some(&reconciled.not_found_prs),
                    Some(&reconciled.evicted_open_prs),
                )
            };
            if let Err(e) = sync_res {
                return Err(self.record_shadow_err(owner, name, &cfg, e));
            }
            evicted_open_prs_out = reconciled.evicted_open_prs;
        } else if opts.fetch_all_kept == FetchAllKept::On {
            let mut upserts: Vec<Change> = Vec::new();
            for r in &fetched.kept_refs {
                if r.name == format!("refs/heads/{}", cfg.default_branch) {
                    continue;
                }
                let meta = self
                    .dp
                    .commit_info(CommitInfoRequest {
                        owner: owner.to_string(),
                        name: name.to_string(),
                        rev: r.oid.clone(),
                        git_env: Vec::new(),
                    })
                    .ok();
                let mut title = r.name.trim_start_matches("refs/heads/").to_string();
                if let Some(m) = &meta
                    && !m.subject.is_empty()
                {
                    title = m.subject.clone();
                }
                let c = Change {
                    source_ref: r.name.clone(),
                    target_branch: cfg.default_branch.clone(),
                    base_oid: fetched.base_oid.clone(),
                    head_oid: r.oid.clone(),
                    title,
                    state: ChangeStateKind::Open,
                    // Imported upstream refs have no authenticated Graft
                    // principal owner; leave the author unowned (legacy-empty
                    // ownership) so a pushing principal can adopt/update the
                    // branch change without inheriting an untrusted Git
                    // commit-author string.
                    author: zero_principal(),
                    ..zero_change()
                };
                let evaluated = match self.evaluate_change(owner, name, &[], c.clone()) {
                    Ok((ev, _)) => ev,
                    Err(_) => c,
                };
                upserts.push(evaluated);
            }
            let sync_res = {
                let mutation_lock = self.repo_mutation_lock(owner, name);
                let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
                self.store
                    .sync_changes_batch(owner, name, upserts, None, None)
            };
            if let Err(e) = sync_res {
                return Err(self.record_shadow_err(owner, name, &cfg, e));
            }
        }

        let open_changes = self
            .store
            .list_changes(owner, name, Some(ChangeStateKind::Open))
            .unwrap_or_default();
        let (radar, train) = std::thread::scope(|scope| {
            let r = scope.spawn(|| self.build_radar(owner, name).ok());
            let t = self.simulate_train(owner, name).ok();
            (r.join().ok().flatten(), t)
        });
        let radar = radar.unwrap_or_else(|| RadarReport {
            repo: cfg.full_name(),
            base_branch: cfg.default_branch.clone(),
            base_oid: String::new(),
            active_changes: 0,
            pair_overlaps: Vec::new(),
            hotspot_contention: Vec::new(),
            dangling_deletions: Vec::new(),
            budget_alerts: Vec::new(),
            generated_at: timex::now(),
        });
        let train = train.unwrap_or_else(|| TrainReport {
            repo: cfg.full_name(),
            base_branch: cfg.default_branch.clone(),
            base_oid: String::new(),
            final_tree_oid: String::new(),
            clean_count: 0,
            blocked_count: 0,
            cumulative_hotspots: BTreeMap::new(),
            entries: Vec::new(),
            generated_at: timex::now(),
        });

        let mut clean_count: i64 = 0;
        let mut conflict_count: i64 = 0;
        let mut alerts: Vec<String> = Vec::new();
        let mut alerted_map: BTreeMap<i64, Vec<String>> = BTreeMap::new();
        let mut add_alert = |pr: i64, msg: String| {
            alerts.push(msg.clone());
            alerted_map.entry(pr).or_default().push(msg);
        };
        for c in &open_changes {
            match c.mergeability.kind {
                MergeabilityKind::Clean => clean_count += 1,
                MergeabilityKind::Conflict => {
                    conflict_count += 1;
                    let tag = if c.mergeability.mechanical_only {
                        "mechanical"
                    } else {
                        "semantic"
                    };
                    let paths = c.mergeability.conflict_paths.join(", ");
                    add_alert(
                        c.number,
                        format!(
                            "PR #{} conflicts with {} ({tag}): {paths}",
                            c.number, cfg.default_branch
                        ),
                    );
                }
                MergeabilityKind::Unchecked => {}
            }
        }
        for p in &radar.pair_overlaps {
            if matches!(
                p.conflict,
                OverlapConflict::SemanticConflict {} | OverlapConflict::MechanicalOnly {}
            ) {
                let msg = format!(
                    "PR #{} <-> PR #{} pairwise conflict: {}",
                    p.change_a,
                    p.change_b,
                    p.conflict_paths.join(", ")
                );
                alerts.push(msg.clone());
                alerted_map.entry(p.change_a).or_default().push(msg.clone());
                alerted_map.entry(p.change_b).or_default().push(msg);
            }
        }
        for hc in &radar.hotspot_contention {
            let msg = format!(
                "Hotspot contention on {} across PRs {:?}",
                hc.hotspot, hc.changes
            );
            alerts.push(msg.clone());
            for pr in &hc.changes {
                alerted_map.entry(*pr).or_default().push(msg.clone());
            }
        }
        for dd in &radar.dangling_deletions {
            let detail = match &dd.reason {
                DanglingReferenceReason::TouchedDeletedPath {} => {
                    "touches deleted path".to_string()
                }
                DanglingReferenceReason::ContentReference { referencing_path } => {
                    format!("references deleted path in {referencing_path}")
                }
            };
            let msg = format!(
                "Dangling deletion: PR #{} deletes {} while PR #{} {detail}",
                dd.deleted_by, dd.deleted_path, dd.referenced_by
            );
            alerts.push(msg.clone());
            alerted_map
                .entry(dd.deleted_by)
                .or_default()
                .push(msg.clone());
            alerted_map.entry(dd.referenced_by).or_default().push(msg);
        }
        for ba in &radar.budget_alerts {
            // Keep repo-wide cumulative budget alerts in repo status without
            // attributing them to individual PR drift ledgers.
            alerts.push(format!("Budget alert: {}", ba.summary));
        }
        alerts.sort();
        let alerted_prs: Vec<i64> = alerted_map.keys().copied().collect();

        let now = timex::now();
        let dur_ms = sync_start.elapsed().as_millis() as i64;
        let mut status = ShadowStatus {
            repo: cfg.full_name(),
            upstream_url: cfg.upstream_url.clone(),
            mode: cfg.mode,
            last_sync_at: now.clone(),
            last_error: String::new(),
            base_branch: cfg.default_branch.clone(),
            base_oid: fetched.base_oid.clone(),
            upstream_ref_count: fetched.upstream_ref_count,
            kept_ref_count: fetched.kept_ref_count,
            hidden_ref_count: fetched.hidden_ref_count,
            hidden_prefix_counts: fetched.hidden_prefix_counts.clone(),
            repo_disk_bytes: fetched.repo_disk_bytes,
            open_pr_count: open_changes.len() as i64,
            clean_pr_count: clean_count,
            conflict_pr_count: conflict_count,
            overlap_pair_count: radar.pair_overlaps.len() as i64,
            hotspot_contention: radar.hotspot_contention.len() as i64,
            train_clean_count: train.clean_count,
            train_blocked_count: train.blocked_count,
            pruned_pr_refs: fetched.pruned_pr_refs,
            etag_hit,
            sync_duration_ms: dur_ms,
            warnings: fetched.pr_fetch_warnings.clone(),
            drift_alerts: alerts,
        };
        if !fetched.pr_fetch_warnings.is_empty() {
            status.last_error = fetched.pr_fetch_warnings.join("; ");
        }
        let snapshot = ShadowSnapshot {
            synced_at: now,
            base_oid: fetched.base_oid,
            repo_disk_bytes: fetched.repo_disk_bytes,
            hidden_ref_count: fetched.hidden_ref_count,
            open_pr_count: open_changes.len() as i64,
            conflict_pr_count: conflict_count,
            overlap_pair_count: radar.pair_overlaps.len() as i64,
            hotspot_contention: radar.hotspot_contention.len() as i64,
            train_clean_count: train.clean_count,
            train_blocked_count: train.blocked_count,
            etag_hit,
            pruned_pr_refs: fetched.pruned_pr_refs,
            sync_duration_ms: dur_ms,
            alerted_prs,
        };
        let finalize_res = {
            let mutation_lock = self.repo_mutation_lock(owner, name);
            let _mutation_guard = mutation_lock.lock().unwrap_or_else(|e| e.into_inner());
            self.store.finalize_shadow_sync(
                owner,
                name,
                status.clone(),
                snapshot,
                &alerted_map,
                &evicted_open_prs_out,
            )
        };
        if let Err(e) = finalize_res {
            return Err(self.record_shadow_err(owner, name, &cfg, e));
        }
        Ok(status)
    }

    /// Targeted sub-second shadow fetch driven by an inbound GitHub webhook
    /// (`push` or `pull_request`), refreshing only the affected branch/tag/PR
    /// refspecs without scanning all upstream refs.
    pub fn shadow_webhook_sync(
        &self,
        owner: &str,
        name: &str,
        targeted_refspecs: Vec<String>,
    ) -> CpResult<graft_core::wire::ShadowFetchResponse> {
        let cfg = self.store.get_repo(owner, name)?;
        if !matches!(
            cfg.mode,
            graft_core::model::RepoModeKind::ShadowReadOnly
                | graft_core::model::RepoModeKind::ShadowWriteThrough
        ) {
            return Err(CpError::Rpc(graft_core::traits::RpcError::Conflict(
                format!(
                    "repo {} is in {:?} mode; inbound GitHub shadow webhook requires shadow mode",
                    cfg.full_name(),
                    cfg.mode
                ),
            )));
        }
        if cfg.upstream_url.is_empty() {
            return Err(CpError::invalid(format!(
                "repo {} has no upstream_url configured",
                cfg.full_name()
            )));
        }
        if targeted_refspecs.is_empty() || targeted_refspecs.len() > 8 {
            return Err(CpError::invalid(
                "targeted_refspecs must contain 1..=8 refspecs",
            ));
        }
        let fetched = self.run_fenced_epoch(owner, name, |epoch| {
            self.dp.shadow_fetch(ShadowFetchRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                upstream_url: cfg.upstream_url.clone(),
                default_branch: cfg.default_branch.clone(),
                hide_ref_prefixes: cfg.hide_ref_prefixes.clone(),
                shallow_depth: 0,
                fetch_all_kept: false,
                pr_numbers: Vec::new(),
                targeted_refspecs: targeted_refspecs.clone(),
                fencing_epoch: epoch,
            })
        })?;
        self.count_metric_deferred(owner, name, |m| m.shadow_sync_ok += 1);
        let _ = self.store.emit(
            &cfg.full_name(),
            "shadow.webhook_synced",
            serde_json::json!({
                "base_oid": fetched.base_oid,
                "refspecs": targeted_refspecs,
                "warnings": fetched.pr_fetch_warnings,
            }),
        );
        Ok(fetched)
    }

    fn record_shadow_err(
        &self,
        owner: &str,
        name: &str,
        cfg: &RepoConfig,
        err: CpError,
    ) -> CpError {
        let mut prev = self
            .store
            .get_shadow(owner, name)
            .unwrap_or_else(|_| ShadowStatus::empty_for(cfg));
        prev.repo = cfg.full_name();
        prev.upstream_url = cfg.upstream_url.clone();
        prev.mode = cfg.mode;
        prev.last_error = err.to_string();
        let _ = self.store.update_shadow(owner, name, prev);
        self.count_metric(owner, name, |m| m.shadow_sync_failed += 1);
        err
    }

    /// Maintenance: geometric repack / reftable pack-refs / CAS GC / bundle
    /// refresh via DP plus CP closed-change retention compaction (#15, #18).
    pub fn maintain_repo(
        &self,
        owner: &str,
        name: &str,
        artifact_max_age_sec: i64,
        refresh_bundle: bool,
    ) -> CpResult<graft_core::wire::MaintainResponse> {
        self.maintain_repo_with_retention(owner, name, artifact_max_age_sec, refresh_bundle, None)
    }

    /// Maintenance with optional per-call override for
    /// `closed_change_retention_seconds` (#15, #18).
    pub fn maintain_repo_with_retention(
        &self,
        owner: &str,
        name: &str,
        artifact_max_age_sec: i64,
        refresh_bundle: bool,
        closed_change_retention_seconds: Option<u64>,
    ) -> CpResult<graft_core::wire::MaintainResponse> {
        let cfg = self.store.get_repo(owner, name)?;
        let lock = self.repo_shadow_lock(&format!("{owner}/{name}"));
        let _guard = lock.lock().expect("shadow lock poisoned");
        let mut resp = self.dp.maintain(MaintainRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            default_branch: cfg.default_branch,
            artifact_max_age_seconds: artifact_max_age_sec,
            refresh_bundle,
        })?;
        if let Some(graft_core::wire::BundleRefreshOutcome::SkippedBudget {
            reclaimed_bytes, ..
        }) = resp.bundle_outcome.as_ref()
        {
            let reclaimed = *reclaimed_bytes;
            self.count_metric(owner, name, |m| {
                m.bundle_budget_skipped = m.bundle_budget_skipped.saturating_add(1);
                m.bundle_bytes_reclaimed = m.bundle_bytes_reclaimed.saturating_add(reclaimed);
            });
        }
        let repo_key = format!("{owner}/{name}");
        self.train_plan_cache
            .write()
            .expect("train plan cache poisoned")
            .retain(|k, _| k.repo != repo_key);
        let pruned =
            self.store
                .compact_closed_changes(owner, name, closed_change_retention_seconds)?;
        resp.closed_changes_pruned = pruned as i64;
        Ok(resp)
    }

    /// Git Data API: resolve a single ref respecting `refs/graft/` and
    /// `hide_ref_prefixes` (#19).
    pub fn get_git_ref(
        &self,
        owner: &str,
        name: &str,
        raw_ref: &str,
        show_all: bool,
    ) -> CpResult<(String, String)> {
        let cfg = self.store.get_repo(owner, name)?;
        let trimmed = raw_ref.trim().trim_start_matches('/');
        if trimmed.is_empty()
            || trimmed.contains("..")
            || trimmed.contains("@{")
            || trimmed
                .bytes()
                .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'~' | b'^' | b':' | b'\\'))
        {
            return Err(CpError::invalid(format!("invalid ref name: {raw_ref:?}")));
        }
        let full_ref = if trimmed.starts_with("refs/") {
            trimmed.to_string()
        } else {
            format!("refs/{trimmed}")
        };
        let head_target = repo_head_target(self, &cfg);
        if !show_all
            && is_hidden_revision_with_head(trimmed, &cfg.hide_ref_prefixes, head_target.as_deref())
        {
            return Err(CpError::not_found(format!("ref {full_ref} not found")));
        }
        let resolved = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: full_ref.clone(),
            git_env: Vec::new(),
        })?;
        if !resolved.found || resolved.oid.is_empty() {
            return Err(CpError::not_found(format!("ref {full_ref} not found")));
        }
        Ok((full_ref, resolved.oid))
    }

    /// Git Data API: atomically create a new ref under `FencingEpoch` (#19).
    pub fn create_git_ref(
        &self,
        owner: &str,
        name: &str,
        raw_ref: &str,
        sha: &str,
        caller_role: Role,
    ) -> CpResult<(String, String, u64)> {
        let cfg = self.store.get_repo(owner, name)?;
        let full_ref = normalize_public_git_ref(raw_ref)?;
        if !is_valid_hex_oid(sha) {
            return Err(CpError::invalid("sha must be a 40-character hex OID"));
        }
        ensure_git_ref_writable(&cfg, &full_ref, caller_role, false, false)?;
        let target = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: sha.to_string(),
            git_env: Vec::new(),
        })?;
        if !target.found || target.oid.is_empty() {
            return Err(CpError::invalid(format!("target object {sha} not found")));
        }
        let ((), epoch) = self.run_fenced_epoch_with_id(owner, name, |epoch| {
            self.dp.update_ref(UpdateRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                r#ref: full_ref.clone(),
                new_oid: target.oid.clone(),
                expected_old_oid: ZERO_OID.to_string(),
                fencing_epoch: epoch,
            })
        })?;
        Ok((full_ref, target.oid, epoch))
    }

    /// Git Data API: atomically update an existing ref with CAS + `FencingEpoch` (#19).
    pub fn update_git_ref(
        &self,
        owner: &str,
        name: &str,
        req: GitRefUpdate,
        caller_role: Role,
    ) -> CpResult<(String, String, u64)> {
        let cfg = self.store.get_repo(owner, name)?;
        let full_ref = normalize_public_git_ref(&req.ref_name)?;
        if !is_valid_hex_oid(&req.new_oid) {
            return Err(CpError::invalid("sha must be a 40-character hex OID"));
        }
        if !req.expected_old_oid.is_empty() && !is_valid_hex_oid(&req.expected_old_oid) {
            return Err(CpError::invalid(
                "expected_old_sha must be a 40-character hex OID",
            ));
        }
        ensure_git_ref_writable(&cfg, &full_ref, caller_role, false, req.force)?;
        let current = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: full_ref.clone(),
            git_env: Vec::new(),
        })?;
        if !current.found || current.oid.is_empty() {
            return Err(CpError::not_found(format!("ref {full_ref} not found")));
        }
        if !req.expected_old_oid.is_empty() && current.oid != req.expected_old_oid {
            return Err(CpError::Rpc(RpcError::Conflict(format!(
                "ref {full_ref} is at {}, expected {}",
                current.oid, req.expected_old_oid
            ))));
        }
        let target = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: req.new_oid.clone(),
            git_env: Vec::new(),
        })?;
        if !target.found || target.oid.is_empty() {
            return Err(CpError::invalid(format!(
                "target object {} not found",
                req.new_oid
            )));
        }
        if !req.force && current.oid != target.oid {
            let diff = self.dp.diff(DiffRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                base: current.oid.clone(),
                head: target.oid.clone(),
                git_env: Vec::new(),
                mode: DiffMode::MergeBaseOnly {},
            })?;
            if !diff.has_merge_base || diff.merge_base != current.oid {
                return Err(CpError::Rpc(RpcError::Conflict(
                    "update is not a fast-forward; set force=true with maintainer role".to_string(),
                )));
            }
        }
        let ((), epoch) = self.run_fenced_epoch_with_id(owner, name, |epoch| {
            self.dp.update_ref(UpdateRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                r#ref: full_ref.clone(),
                new_oid: target.oid.clone(),
                expected_old_oid: current.oid.clone(),
                fencing_epoch: epoch,
            })
        })?;
        Ok((full_ref, target.oid, epoch))
    }

    /// Git Data API: atomically delete an existing ref with CAS + `FencingEpoch` (#19).
    pub fn delete_git_ref(
        &self,
        owner: &str,
        name: &str,
        raw_ref: &str,
        expected_old_oid: &str,
        caller_role: Role,
    ) -> CpResult<(String, u64)> {
        let cfg = self.store.get_repo(owner, name)?;
        let full_ref = normalize_public_git_ref(raw_ref)?;
        if !expected_old_oid.is_empty() && !is_valid_hex_oid(expected_old_oid) {
            return Err(CpError::invalid(
                "expected_old_sha must be a 40-character hex OID",
            ));
        }
        ensure_git_ref_writable(&cfg, &full_ref, caller_role, true, false)?;
        let current = self.dp.resolve_ref(ResolveRefRequest {
            owner: owner.to_string(),
            name: name.to_string(),
            rev: full_ref.clone(),
            git_env: Vec::new(),
        })?;
        if !current.found || current.oid.is_empty() {
            return Err(CpError::not_found(format!("ref {full_ref} not found")));
        }
        if !expected_old_oid.is_empty() && current.oid != expected_old_oid {
            return Err(CpError::Rpc(RpcError::Conflict(format!(
                "ref {full_ref} is at {}, expected {}",
                current.oid, expected_old_oid
            ))));
        }
        let ((), epoch) = self.run_fenced_epoch_with_id(owner, name, |epoch| {
            self.dp.update_ref(UpdateRefRequest {
                owner: owner.to_string(),
                name: name.to_string(),
                r#ref: full_ref.clone(),
                new_oid: ZERO_OID.to_string(),
                expected_old_oid: current.oid.clone(),
                fencing_epoch: epoch,
            })
        })?;
        Ok((full_ref, epoch))
    }

    /// Spawn the periodic shadow-sync loop (method form on an `Arc`).
    #[must_use]
    pub fn start_shadow_loop(
        self: &Arc<Self>,
        interval: Duration,
        run_on_start: bool,
        opts: ShadowSyncOptions,
    ) -> LoopHandle {
        start_shadow_loop(self.clone(), interval, run_on_start, opts)
    }

    /// Spawn the periodic maintenance loop (method form on an `Arc`).
    #[must_use]
    pub fn start_maintenance_loop(
        self: &Arc<Self>,
        interval: Duration,
        artifact_max_age_sec: i64,
    ) -> LoopHandle {
        start_maintenance_loop(self.clone(), interval, artifact_max_age_sec)
    }

    // -- GitHub fetch + pagination -----------------------------------------

    fn resolve_github_api_base(&self, cfg: &RepoConfig) -> String {
        if !cfg.github_api_base.is_empty() {
            cfg.github_api_base.clone()
        } else if !self.github_api_base.is_empty() {
            self.github_api_base.clone()
        } else {
            std::env::var("GRAFT_GITHUB_API_BASE").unwrap_or_default()
        }
    }

    fn github_transport(&self, repo_api_base: &str) -> (bool, String) {
        let base_url = if !repo_api_base.is_empty() {
            repo_api_base.trim_end_matches('/').to_string()
        } else if !self.github_api_base.is_empty() {
            self.github_api_base.trim_end_matches('/').to_string()
        } else {
            std::env::var("GRAFT_GITHUB_API_BASE")
                .unwrap_or_default()
                .trim_end_matches('/')
                .to_string()
        };
        if base_url.is_empty() {
            if gh_available() {
                (true, base_url)
            } else {
                (false, "https://api.github.com".to_string())
            }
        } else {
            (false, base_url)
        }
    }

    fn fetch_github_pr(
        &self,
        owner: &str,
        repo: &str,
        number: i64,
        repo_api_base: &str,
    ) -> CpResult<GithubPrLookup> {
        let (use_gh, base_url) = self.github_transport(repo_api_base);
        let path = format!("repos/{owner}/{repo}/pulls/{number}");
        let resp = if use_gh {
            github::fetch_via_gh(&path, "")?
        } else {
            let url = format!("{base_url}/{path}");
            github::fetch_via_http(&url, "", &github::github_token())?
        };
        if resp.status == 404 {
            return Ok(GithubPrLookup::NotFound {});
        }
        if resp.status != 200 {
            return Err(CpError::Upstream(format!(
                "github api HTTP {}: {}",
                resp.status,
                String::from_utf8_lossy(&resp.body).trim()
            )));
        }
        let pr = serde_json::from_slice::<GithubPR>(&resp.body)
            .map_err(|e| CpError::Upstream(format!("decode github pull #{number}: {e}")))?;
        Ok(GithubPrLookup::Found(Box::new(pr)))
    }

    fn run_shadow_diffs(
        &self,
        owner: &str,
        name: &str,
        jobs: &[(usize, String, String)],
    ) -> Vec<Option<DiffResponse>> {
        parallel_map_opt(jobs, 6, |(_, base, head)| {
            self.dp
                .diff(DiffRequest {
                    owner: owner.to_string(),
                    name: name.to_string(),
                    base: base.clone(),
                    head: head.clone(),
                    git_env: Vec::new(),
                    mode: DiffMode::RequireMergeBase {},
                })
                .ok()
        })
    }

    fn reconcile_disappeared_prs(
        &self,
        gh_owner: &str,
        gh_repo: &str,
        repo_api_base: &str,
        existing_by_num: &HashMap<i64, Change>,
        open_nums: &HashSet<i64>,
        upserts: &mut Vec<Change>,
    ) -> ReconciledDisappearedPrs {
        const MAX_DISAPPEARED_PR_LOOKUPS: usize = 20;
        const MAX_PARALLEL_PR_LOOKUPS: usize = 4;
        let mut out = ReconciledDisappearedPrs {
            evicted_open_prs: HashSet::new(),
            not_found_prs: HashSet::new(),
        };
        let mut disappeared: Vec<i64> = existing_by_num
            .iter()
            .filter(|(num, c)| c.change_id.starts_with("gh-pr-") && !open_nums.contains(num))
            .map(|(num, _)| *num)
            .collect();
        disappeared.sort_unstable_by(|a, b| b.cmp(a));
        // Unverified PRs beyond the per-sync lookup cap stay omitted from both
        // `not_found_prs` and `evicted_open_prs` so `sync_changes_batch` keeps
        // them Open with leases intact until a later sync verifies them.
        disappeared.truncate(MAX_DISAPPEARED_PR_LOOKUPS);

        let targets: Vec<(i64, &Change)> = disappeared
            .into_iter()
            .filter_map(|pr_num| existing_by_num.get(&pr_num).map(|prev| (pr_num, prev)))
            .collect();
        let lookups: Vec<Option<CpResult<GithubPrLookup>>> = if targets.len() <= 1 {
            targets
                .iter()
                .map(|(pr_num, _)| {
                    Some(self.fetch_github_pr(gh_owner, gh_repo, *pr_num, repo_api_base))
                })
                .collect()
        } else {
            let workers = targets.len().min(MAX_PARALLEL_PR_LOOKUPS);
            let next = AtomicUsize::new(0);
            let mut results: Vec<Option<CpResult<GithubPrLookup>>> =
                (0..targets.len()).map(|_| None).collect();
            std::thread::scope(|scope| {
                let handles: Vec<_> = (0..workers)
                    .map(|_| {
                        scope.spawn(|| {
                            let mut local = Vec::new();
                            loop {
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                if i >= targets.len() {
                                    break;
                                }
                                let res = self.fetch_github_pr(
                                    gh_owner,
                                    gh_repo,
                                    targets[i].0,
                                    repo_api_base,
                                );
                                local.push((i, res));
                            }
                            local
                        })
                    })
                    .collect();
                for h in handles {
                    if let Ok(batch) = h.join() {
                        for (i, res) in batch {
                            results[i] = Some(res);
                        }
                    }
                }
            });
            results
        };

        for ((pr_num, prev), lookup_opt) in targets.into_iter().zip(lookups) {
            let Some(lookup) = lookup_opt else {
                continue;
            };
            let gh_pr = match lookup {
                Ok(GithubPrLookup::Found(pr)) => *pr,
                Ok(GithubPrLookup::NotFound {}) => {
                    out.not_found_prs.insert(pr_num);
                    continue;
                }
                Err(_) => {
                    // Transient GitHub/transport failure: keep Open with leases
                    // intact rather than fabricating a close.
                    continue;
                }
            };
            let is_merged = gh_pr
                .merged_at
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !is_merged && gh_pr.state.eq_ignore_ascii_case("open") {
                // Still open on GitHub (evicted from the bounded open-PR page);
                // drop from the active snapshot without fabricating a close.
                out.evicted_open_prs.insert(pr_num);
                continue;
            }
            let mut next = prev.clone();
            if !gh_pr.head.sha.is_empty() {
                next.head_oid = gh_pr.head.sha;
            }
            next.updated_at = if gh_pr.updated_at.is_zero() {
                timex::now()
            } else {
                gh_pr.updated_at
            };
            if is_merged {
                next.state = ChangeStateKind::Merged;
                next.merged_commit_oid = gh_pr.merge_commit_sha.unwrap_or_default();
            } else {
                next.state = ChangeStateKind::Closed;
            }
            upserts.push(next);
        }
        out
    }

    fn fetch_github_open_prs(
        &self,
        owner: &str,
        repo: &str,
        limit: i64,
        repo_api_base: &str,
    ) -> CpResult<(Vec<GithubPR>, bool)> {
        let limit = if limit <= 0 { 25 } else { limit };
        let cache_key = format!("{owner}/{repo}");
        let cached = self
            .pr_cache
            .lock()
            .expect("pr cache poisoned")
            .get(&cache_key)
            .cloned();

        let per_page = limit.min(100);
        let (use_gh, base_url) = self.github_transport(repo_api_base);

        let mut next_path = format!(
            "repos/{owner}/{repo}/pulls?state=open&sort=updated&direction=desc&per_page={per_page}"
        );
        let mut all: Vec<GithubPR> = Vec::new();
        let mut page1_etag = String::new();
        let mut page = 1u32;

        while !next_path.is_empty() && (all.len() as i64) < limit {
            let if_none_match = if page == 1 {
                cached
                    .as_ref()
                    .filter(|c| !c.etag.is_empty() && c.limit == limit)
                    .map(|c| c.etag.clone())
                    .unwrap_or_default()
            } else {
                String::new()
            };

            let resp: RawHttpResponse = if use_gh {
                let validated = github::validate_github_next_link(&base_url, &next_path, true)?;
                github::fetch_via_gh(&validated, &if_none_match)?
            } else {
                let req_url = github::validate_github_next_link(&base_url, &next_path, false)?;
                github::fetch_via_http(&req_url, &if_none_match, &github::github_token())?
            };

            if resp.status == 304
                && page == 1
                && let Some(c) = &cached
            {
                return Ok((c.prs.clone(), true));
            }
            if resp.status != 200 {
                return Err(CpError::Upstream(format!(
                    "github api HTTP {}: {}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body).trim()
                )));
            }
            if page == 1 && !resp.etag.is_empty() {
                page1_etag = resp.etag.clone();
            }
            let page_prs: Vec<GithubPR> = serde_json::from_slice(&resp.body)
                .map_err(|e| CpError::Upstream(format!("decode github pulls page {page}: {e}")))?;
            let page_len = page_prs.len();
            all.extend(page_prs);
            if page_len < per_page as usize || all.len() as i64 >= limit {
                break;
            }
            next_path = github::parse_next_link(&resp.link);
            page += 1;
        }

        if all.len() as i64 > limit {
            all.truncate(limit as usize);
        }
        if !page1_etag.is_empty() {
            let mut cache = self.pr_cache.lock().expect("pr cache poisoned");
            cache.insert(
                cache_key,
                CachedGithubPrs {
                    etag: page1_etag,
                    limit,
                    prs: all.clone(),
                },
            );
        }
        Ok((all, false))
    }

    // -- helpers -----------------------------------------------------------

    fn active_changes(&self, owner: &str, name: &str) -> CpResult<Vec<Change>> {
        self.store.list_active_changes(owner, name)
    }
}

// -- ControlPlaneClient trait impl -----------------------------------------

impl ControlPlaneClient for ControlPlane {
    fn authorize_git(&self, req: AuthorizeGitRequest) -> Result<AuthorizeGitResponse, RpcError> {
        ControlPlane::authorize_git(self, req).map_err(|e| e.to_rpc())
    }

    fn handle_hook(&self, req: HookRequest) -> Result<HookResponse, RpcError> {
        ControlPlane::handle_hook(self, req).map_err(|e| e.to_rpc())
    }
}

// -- background loops -------------------------------------------------------

/// Handle for one or more spawned background loops.
pub struct LoopHandle {
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl LoopHandle {
    /// Signal the loop(s) to stop at the next tick boundary.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Wait for every loop thread to finish.
    pub fn join(&self) {
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.threads.lock().expect("loop handle poisoned");
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

impl Drop for LoopHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let handles: Vec<JoinHandle<()>> = {
            let mut guard = self.threads.lock().expect("loop handle poisoned");
            std::mem::take(&mut *guard)
        };
        for h in handles {
            let _ = h.join();
        }
    }
}

fn sleep_until_stop(stop: &AtomicBool, total: Duration) -> bool {
    let step = Duration::from_millis(100);
    let mut waited = Duration::ZERO;
    while waited < total {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let chunk = step.min(total - waited);
        std::thread::sleep(chunk);
        waited += chunk;
    }
    !stop.load(Ordering::SeqCst)
}

/// Reconcile Primary+upstream repos with bounded parallelism (up to 4 workers)
/// so multi-repo fleets converge in one round-trip instead of serially.
fn run_peer_reconcile_pass(cp: &ControlPlane, stop: &AtomicBool) {
    run_peer_reconcile_pass_with_policy(cp, stop, peer_auto_heal_policy_from_env());
}

/// Reconcile Primary+upstream repos under an explicit [`PeerAutoHealPolicy`].
///
/// When the policy is [`PeerAutoHealPolicy::Enabled {}`] and a repo converges
/// to [`PeerSyncState::Diverged {}`], invoke Wave 10's Cairn-gated lossless
/// self-heal and log the outcome without aborting the rest of the pass.
pub fn run_peer_reconcile_pass_with_policy(
    cp: &ControlPlane,
    stop: &AtomicBool,
    policy: PeerAutoHealPolicy,
) {
    let now_s = timex::now().unix_seconds();
    let targets: Vec<RepoConfig> = cp
        .store
        .list_repos()
        .into_iter()
        .filter(|cfg| {
            if cfg.mode != graft_core::model::RepoModeKind::Primary || cfg.upstream_url.is_empty() {
                return false;
            }
            if let Ok(Some(st)) = cp.store.get_peer_status(&cfg.owner, &cfg.name)
                && matches!(st.state, PeerSyncState::Failed {})
                && st.last_sync_at.unix_seconds() > 0
            {
                let wait_s = peer_failed_backoff(st.consecutive_failures).as_secs() as i64;
                if now_s.saturating_sub(st.last_sync_at.unix_seconds()) < wait_s {
                    return false;
                }
            }
            true
        })
        .collect();
    if targets.is_empty() {
        return;
    }
    let workers = targets.len().min(4);
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let idx = next.fetch_add(1, Ordering::Relaxed);
                let Some(cfg) = targets.get(idx) else {
                    return;
                };
                match cp.reconcile_peer(&cfg.owner, &cfg.name) {
                    Ok(st) => {
                        let err_suffix = if st.last_error.is_empty() {
                            String::new()
                        } else {
                            format!(" err={}", sanitize_log_error(&st.last_error))
                        };
                        timex::log_line(format!(
                            "peer reconcile {} ok: state={} relation={} local={} peer={} failures={}{err_suffix}",
                            cfg.full_name(),
                            st.state.kind_str(),
                            st.relation.kind_str(),
                            short_oid(&st.local_oid),
                            short_oid(&st.peer_oid),
                            st.consecutive_failures
                        ));
                        if matches!(st.state, PeerSyncState::Diverged {})
                            && matches!(policy, PeerAutoHealPolicy::Enabled {})
                        {
                            log_peer_auto_heal_result(
                                cfg.full_name(),
                                cp.maybe_auto_heal_diverged_peer(
                                    &cfg.owner,
                                    &cfg.name,
                                    "graft-auto-heal",
                                    true,
                                ),
                            );
                        }
                    }
                    Err(e) => timex::log_line(format!(
                        "peer reconcile {} failed: {}",
                        cfg.full_name(),
                        sanitize_log_error(&e.to_string())
                    )),
                }
            });
        }
    });
}

fn log_peer_auto_heal_result(repo: String, result: CpResult<Option<PeerHealReport>>) {
    match result {
        Ok(Some(report)) => match report.outcome {
            PeerHealOutcome::HealedSynced {} => timex::log_line(format!(
                "peer auto-heal {repo} healed: change={} commit={} state={}",
                report.change_number,
                short_oid(&report.merged_commit_oid),
                report.peer_status.state.kind_str()
            )),
            PeerHealOutcome::ConflictManualRequired { conflict_paths } => {
                timex::log_line(format!(
                    "peer auto-heal {repo} conflict_manual_required: change={} paths={}",
                    report.change_number,
                    conflict_paths.join(",")
                ));
            }
        },
        Ok(None) => timex::log_line(format!(
            "peer auto-heal {repo} skipped: cairn gate declined auto-merge"
        )),
        Err(e) => timex::log_line(format!(
            "peer auto-heal {repo} failed: {}",
            sanitize_log_error(&e.to_string())
        )),
    }
}

/// Run one pass of non-Primary shadow syncs independently of PeerReconcile.
fn run_shadow_sync_pass(cp: &ControlPlane, opts: &ShadowSyncOptions, stop: &AtomicBool) {
    for cfg in cp.store.list_repos() {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        if cfg.upstream_url.is_empty() || cfg.mode == graft_core::model::RepoModeKind::Primary {
            continue;
        }
        match cp.shadow_sync(&cfg.owner, &cfg.name, opts.clone()) {
            Ok(st) => timex::log_line(format!(
                "shadow sync {} ok: refs={} (hidden={} pruned_prs={} etag={}) prs={} clean={} conflict={} overlaps={} train_clean={}/{}",
                cfg.full_name(),
                st.upstream_ref_count,
                st.hidden_ref_count,
                st.pruned_pr_refs,
                st.etag_hit,
                st.open_pr_count,
                st.clean_pr_count,
                st.conflict_pr_count,
                st.overlap_pair_count,
                st.train_clean_count,
                st.train_clean_count + st.train_blocked_count
            )),
            Err(e) => timex::log_line(format!("shadow sync {} failed: {e}", cfg.full_name())),
        }
    }
}

/// Spawn decoupled background sync loops: a fast bounded-parallel PeerReconcile
/// loop (woken immediately by lands) and an independent Shadow sync loop so
/// heavy shadow mirrors never delay Primary peer pushes.
#[must_use]
pub fn start_shadow_loop(
    cp: Arc<ControlPlane>,
    interval: Duration,
    run_on_start: bool,
    opts: ShadowSyncOptions,
) -> LoopHandle {
    let stop = Arc::new(AtomicBool::new(false));

    // Loop 1: Primary PeerReconcile (woken immediately on land/train).
    let stop_peer = stop.clone();
    let cp_peer = Arc::clone(&cp);
    let peer_thread = std::thread::spawn(move || {
        let mut seen = cp_peer.peer_wake_count();
        if run_on_start {
            run_peer_reconcile_pass(&cp_peer, &stop_peer);
        }
        loop {
            if stop_peer.load(Ordering::SeqCst) {
                break;
            }
            let timeout = peer_poll_interval(&cp_peer, interval);
            cp_peer.wait_peer_wake(&stop_peer, timeout, seen);
            seen = cp_peer.peer_wake_count();
            if stop_peer.load(Ordering::SeqCst) {
                break;
            }
            run_peer_reconcile_pass(&cp_peer, &stop_peer);
        }
    });

    // Loop 2: Shadow read-only / write-through sync (independent of peer wakes).
    let stop_shadow = stop.clone();
    let cp_shadow = cp;
    let shadow_thread = std::thread::spawn(move || {
        if run_on_start {
            run_shadow_sync_pass(&cp_shadow, &opts, &stop_shadow);
        }
        while sleep_until_stop(&stop_shadow, interval) {
            run_shadow_sync_pass(&cp_shadow, &opts, &stop_shadow);
        }
    });

    LoopHandle {
        stop,
        threads: Mutex::new(vec![peer_thread, shadow_thread]),
    }
}

/// Render an error into a compact single-line log suffix with any embedded
/// `://userinfo@` credentials stripped.
fn sanitize_log_error(raw: &str) -> String {
    let mut cleaned = String::with_capacity(raw.len().min(240));
    let mut rest = raw;
    while let Some(idx) = rest.find("://") {
        cleaned.push_str(&rest[..idx + 3]);
        rest = &rest[idx + 3..];
        let end = rest
            .find(|c: char| c.is_whitespace() || c == '/' || c == '\'' || c == '"')
            .unwrap_or(rest.len());
        let auth = &rest[..end];
        if let Some(at) = auth.rfind('@') {
            cleaned.push_str("<redacted>@");
            cleaned.push_str(&auth[at + 1..]);
        } else {
            cleaned.push_str(auth);
        }
        rest = &rest[end..];
    }
    cleaned.push_str(rest);
    let single: String = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if single.len() <= 240 {
        single
    } else {
        let mut end = 240;
        while !single.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &single[..end])
    }
}

/// Spawn the periodic maintenance loop.
#[must_use]
pub fn start_maintenance_loop(
    cp: Arc<ControlPlane>,
    interval: Duration,
    artifact_max_age_sec: i64,
) -> LoopHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_t = stop.clone();
    let thread = std::thread::spawn(move || {
        while sleep_until_stop(&stop_t, interval) {
            for cfg in cp.store.list_repos() {
                if stop_t.load(Ordering::SeqCst) {
                    return;
                }
                match cp.maintain_repo(&cfg.owner, &cfg.name, artifact_max_age_sec, true) {
                    Ok(r) => timex::log_line(format!(
                        "maintenance {} ok: packs={}->{} refs={}->{} disk={:.1}MiB->{:.1}MiB bundle={:.1}MiB artifacts_swept={} closed_pruned={} duration={}ms",
                        cfg.full_name(),
                        r.packs_before,
                        r.packs_after,
                        r.ref_tables_before,
                        r.ref_tables_after,
                        r.disk_bytes_before as f64 / 1024.0 / 1024.0,
                        r.disk_bytes_after as f64 / 1024.0 / 1024.0,
                        r.bundle_bytes as f64 / 1024.0 / 1024.0,
                        r.artifacts_swept,
                        r.closed_changes_pruned,
                        r.duration_ms
                    )),
                    Err(e) => {
                        timex::log_line(format!("maintenance {} failed: {e}", cfg.full_name()))
                    }
                }
            }
        }
    });
    LoopHandle {
        stop,
        threads: Mutex::new(vec![thread]),
    }
}

// -- pure helpers ----------------------------------------------------------

struct EvalPrefetch<'a> {
    owner: &'a str,
    name: &'a str,
    git_env: &'a [String],
    target: &'a str,
    base_found: bool,
    base_oid: &'a str,
    diff: Option<&'a DiffResponse>,
    tp: &'a TrustedPolicy,
}

fn apply_diff_blast(tp: &TrustedPolicy, c: &mut Change, all: &[String], deleted: &[String]) {
    let blast = analyze_blast(tp, all);
    c.touched_paths = all.to_vec();
    c.deleted_paths = deleted.to_vec();
    c.blast_modules = blast.modules;
    c.core_paths = blast.core_paths;
    c.hotspot_hits = blast.hotspot_hits;
    c.protected_hits = blast.protected_paths;
}

/// Parse a Go-style comma/space? push option list (`k=v` or bare flag).
#[must_use]
pub fn parse_push_options(raw: &[String]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for o in raw {
        if let Some((k, v)) = o.split_once('=') {
            m.insert(k.trim().to_string(), v.trim().to_string());
        } else {
            let s = o.trim();
            if !s.is_empty() {
                m.insert(s.to_string(), "true".to_string());
            }
        }
    }
    m
}

#[must_use]
pub fn principal_from_hook(actor: &str, opts: &HashMap<String, String>) -> Principal {
    let actor = if actor.is_empty() { "anonymous" } else { actor };
    if let Some(agent) = opts.get("agent")
        && !agent.is_empty()
    {
        return Principal {
            kind: PrincipalKind::Agent,
            login: actor.to_string(),
            agent_id: agent.clone(),
            machine_id: opts.get("machine").cloned().unwrap_or_default(),
            session_id: opts.get("session").cloned().unwrap_or_default(),
            role: None,
        };
    }
    Principal {
        kind: PrincipalKind::Human,
        login: actor.to_string(),
        ..zero_principal()
    }
}

/// Resolve the authoritative principal for a hook request: the data-plane
/// forwarded server-authenticated [`Principal`] wins; otherwise fall back to the
/// legacy actor/push-option derivation for direct in-process callers.
#[must_use]
pub fn principal_for_hook(req: &HookRequest, opts: &HashMap<String, String>) -> Principal {
    if let Some(p) = &req.principal {
        return p.clone();
    }
    principal_from_hook(&req.actor, opts)
}

/// Map a Git hook principal (server-authenticated or legacy actor-derived) to
/// the store-layer change ownership context.
fn hook_change_mutation_auth(principal: &Principal) -> crate::store::ChangeMutationAuth {
    let role = principal.role.unwrap_or(Role::Write);
    if role_at_least(role, Role::Maintainer) {
        crate::store::ChangeMutationAuth::Maintainer {}
    } else {
        crate::store::ChangeMutationAuth::Principal {
            principal: principal.clone(),
        }
    }
}

/// Reserved server-managed `change_id` prefixes (GitHub PR sync, peer
/// divergence tracking, spawn ingest, and auto-generated store ids).
const RESERVED_CHANGE_ID_PREFIXES: [&str; 4] = ["gh-pr-", "peer-diverged-", "spawn-", "chg-"];

/// True when `change_id` is in a server-managed namespace that clients may
/// never supply via HTTP create, push options, or commit trailers.
#[must_use]
pub fn is_reserved_change_id(change_id: &str) -> bool {
    RESERVED_CHANGE_ID_PREFIXES
        .iter()
        .any(|prefix| change_id.starts_with(prefix))
}

/// True when `change_id` is forbidden for `role` on Git hook pushes.
/// `spawn-` remains reserved against ordinary `Write` pushers, while
/// `Maintainer`/`Admin` controllers (such as `spawn integrate`) may push
/// `change-id=spawn-<task_id>` to update and land Spawn-ingested changes.
#[must_use]
pub fn is_reserved_change_id_for_hook(change_id: &str, role: Role) -> bool {
    let kind = if change_id.starts_with("spawn-") {
        GraftPushRbacChangeIdClass::SpawnPrefixed
    } else if is_reserved_change_id(change_id) {
        GraftPushRbacChangeIdClass::ReservedOther
    } else {
        GraftPushRbacChangeIdClass::Regular
    };
    graft_push_rbac_is_change_id_reserved_for_hook(push_rbac_role(role), kind)
}

#[must_use]
pub fn extract_trailer(body: &str, prefix: &str) -> String {
    for line in body.split('\n') {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return rest.trim().to_string();
        }
    }
    String::new()
}

/// Parse a `state` query token into the closed enum.
#[must_use]
pub fn parse_change_state(s: &str) -> Option<ChangeStateKind> {
    match s {
        "open" => Some(ChangeStateKind::Open),
        "queued" => Some(ChangeStateKind::Queued),
        "merged" => Some(ChangeStateKind::Merged),
        "closed" => Some(ChangeStateKind::Closed),
        _ => None,
    }
}

fn gh_available() -> bool {
    let Some(paths) = std::env::var_os("PATH") else {
        return false;
    };
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join("gh");
        if candidate.is_file() {
            return true;
        }
    }
    false
}

type StringSet = HashSet<String>;
type IdxSet = HashSet<usize>;

fn intersect_sorted_capped(a: &HashSet<&str>, b: &HashSet<&str>, limit: usize) -> Vec<String> {
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut hits: Vec<&str> = small
        .iter()
        .copied()
        .filter(|k| large.contains(k))
        .collect();
    hits.sort_unstable();
    hits.truncate(limit);
    hits.into_iter().map(str::to_string).collect()
}

fn blocked_entry(c: &Change, base_oid: &str, reason: String) -> TrainEntry {
    TrainEntry {
        position: 0,
        change_number: c.number,
        change_id: c.change_id.clone(),
        title: c.title.clone(),
        base_oid: base_oid.to_string(),
        head_oid: c.head_oid.clone(),
        status: TrainEntryStatus::Blocked,
        cumulative_tree_oid: String::new(),
        speculative_commit_oid: String::new(),
        conflict_paths: Vec::new(),
        mechanical_only: false,
        hotspot_hits: c.hotspot_hits.clone(),
        reason,
        auto_resolved_paths: Vec::new(),
    }
}

fn skipped_train_entry(
    c: &Change,
    base_oid: &str,
    reason: &str,
    hotspot_hits: Vec<String>,
) -> TrainEntry {
    TrainEntry {
        position: 0,
        change_number: c.number,
        change_id: c.change_id.clone(),
        title: c.title.clone(),
        base_oid: base_oid.to_string(),
        head_oid: c.head_oid.clone(),
        status: TrainEntryStatus::Skipped,
        cumulative_tree_oid: String::new(),
        speculative_commit_oid: String::new(),
        conflict_paths: Vec::new(),
        mechanical_only: false,
        hotspot_hits,
        reason: reason.to_string(),
        auto_resolved_paths: Vec::new(),
    }
}

/// Blocked train entry carrying conflict paths/refusal reason (#26).
fn conflict_entry(c: &Change, base_oid: &str, mr: &MergeTreeResult) -> TrainEntry {
    let reason = if mr.error.is_empty() {
        "conflicts with speculative train tree".to_string()
    } else {
        mr.error.clone()
    };
    let mut entry = blocked_entry(c, base_oid, reason);
    entry.conflict_paths = mr.conflict_paths.clone();
    entry
}

const MAX_DANGLING_ALERTS: usize = 64;
const MAX_DANGLING_BLOBS_PER_CHANGE: usize = 16;
const MAX_DANGLING_BLOB_BYTES: usize = 64 * 1024;
const MIN_DANGLING_NEEDLE_LEN: usize = 5;
const MIN_DANGLING_TAIL_LEN: usize = 8;

const GENERIC_DANGLING_STEMS: &[&str] = &[
    "index", "mod", "lib", "main", "init", "__init__", "utils", "util", "common", "types",
    "config", "tests", "test", "readme", "license", "error", "errors", "model", "models", "client",
    "server", "content", "handler", "handlers", "service", "services", "helper", "helpers",
    "manager", "store", "state", "schema", "router", "routes", "context", "options", "request",
    "response", "message", "messages", "session", "sessions", "event", "events", "metrics",
    "status", "health", "logger", "logging", "cache", "queue", "worker", "driver", "engine",
    "runtime", "core", "base", "shared", "public", "private", "internal", "default", "build",
    "setup", "render", "parser", "format", "output", "input", "action", "actions", "api", "db",
    "auth", "http", "json", "yaml", "xml",
];

const GENERIC_DANGLING_DIRS: &[&str] = &[
    "src", "lib", "pkg", "internal", "app", "cmd", "core", "utils", "common", "test", "tests",
    "spec", "docs", "scripts", "config", "types", "models",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StemLang {
    Rust,
    Python,
    JsTs,
    Cpp,
    Swift,
    Jvm,
}

fn stem_lang(path: &str) -> Option<StemLang> {
    let ext = path.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "rs" => Some(StemLang::Rust),
        "py" => Some(StemLang::Python),
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => Some(StemLang::JsTs),
        "c" | "cc" | "cpp" | "h" | "hpp" => Some(StemLang::Cpp),
        "swift" => Some(StemLang::Swift),
        "kt" | "java" => Some(StemLang::Jvm),
        // Go compiles per package directory; individual .go stems are never imported.
        _ => None,
    }
}

fn compatible_stem_lang(del_path: &str, ref_path: &str) -> bool {
    matches!(
        (stem_lang(del_path), stem_lang(ref_path)),
        (Some(a), Some(b)) if a == b
    )
}

fn parent_dir(path: &str) -> &str {
    path.trim_start_matches("./")
        .rsplit_once('/')
        .map_or("", |(dir, _)| dir)
}

fn same_module_scope(del_path: &str, ref_path: &str) -> bool {
    let dp = parent_dir(del_path);
    let rp = parent_dir(ref_path);
    if dp == rp {
        return true;
    }
    if dp.is_empty() || rp.is_empty() {
        return false;
    }
    parent_dir(dp) == rp || parent_dir(rp) == dp
}

struct DanglingNeedles {
    /// Directory-qualified needles (or non-generic root files with extension)
    /// safe to match across the whole repository.
    path_needles: Vec<String>,
    /// Bare source stems matched only inside the same module scope and language.
    local_needles: Vec<String>,
}

fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn push_unique(out: &mut Vec<String>, s: &str) {
    if !s.is_empty() && !out.iter().any(|x| x == s) {
        out.push(s.to_string());
    }
}

fn deleted_path_needles(deleted_path: &str) -> DanglingNeedles {
    let norm = deleted_path.trim_start_matches("./");
    let mut path_needles: Vec<String> = Vec::new();
    let mut local_needles: Vec<String> = Vec::new();

    let no_ext = match norm.rsplit_once('.') {
        Some((prefix, ext)) if !ext.contains('/') && !prefix.is_empty() => prefix,
        _ => norm,
    };
    let file_name = norm.rsplit('/').next().unwrap_or(norm);
    let stem = file_name
        .rsplit_once('.')
        .map_or(file_name, |(prefix, _)| prefix);
    let stem_lower = stem.to_ascii_lowercase();
    let stem_is_generic = GENERIC_DANGLING_STEMS.contains(&stem_lower.as_str());

    if norm.contains('/') {
        push_unique(&mut path_needles, norm);
        if no_ext.contains('/') && no_ext.len() >= MIN_DANGLING_NEEDLE_LEN {
            push_unique(&mut path_needles, no_ext);
        }
        if let Some((_, sub)) = no_ext.split_once('/')
            && sub.contains('/')
            && sub.len() >= MIN_DANGLING_NEEDLE_LEN
        {
            push_unique(&mut path_needles, sub);
        }
        if let Some((dir_path, _)) = norm.rsplit_once('/') {
            let parent = dir_path.rsplit('/').next().unwrap_or(dir_path);
            let parent_lower = parent.to_ascii_lowercase();
            let parent_is_generic = GENERIC_DANGLING_DIRS.contains(&parent_lower.as_str());
            if !parent_is_generic || !stem_is_generic {
                let tail_file = format!("{parent}/{file_name}");
                if tail_file.len() >= MIN_DANGLING_TAIL_LEN {
                    push_unique(&mut path_needles, &tail_file);
                }
                let tail_stem = format!("{parent}/{stem}");
                if tail_stem.len() >= MIN_DANGLING_TAIL_LEN {
                    push_unique(&mut path_needles, &tail_stem);
                }
            }
        }
    } else if norm.contains('.') && !stem_is_generic && norm.len() >= MIN_DANGLING_NEEDLE_LEN {
        push_unique(&mut path_needles, norm);
    }

    if stem_lang(norm).is_some() && stem.len() >= MIN_DANGLING_NEEDLE_LEN && !stem_is_generic {
        push_unique(&mut local_needles, stem);
    }
    DanglingNeedles {
        path_needles,
        local_needles,
    }
}

fn blob_references_needle(content: &str, needle: &str) -> bool {
    if needle.is_empty() || content.len() < needle.len() {
        return false;
    }
    let mut offset = 0usize;
    while let Some(rel) = content[offset..].find(needle) {
        let start = offset + rel;
        let end = start + needle.len();
        let left_ok = content[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_ident_char(c));
        let right_ok = content[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_ident_char(c));
        if left_ok && right_ok {
            return true;
        }
        offset = end;
    }
    false
}

fn evaluate_budget_alerts(
    tp: &TrustedPolicy,
    changes: &[Change],
    contention: &[HotspotContention],
) -> Vec<BudgetThresholdAlert> {
    let lim = tp.budget_thresholds.resolved();
    let mut alerts: Vec<BudgetThresholdAlert> = Vec::new();

    for hc in contention {
        let count = hc.changes.len() as u64;
        if count > lim.max_hotspot_changes {
            alerts.push(BudgetThresholdAlert {
                kind: BudgetAlertKind::HotspotContention {},
                target: hc.hotspot.clone(),
                current: count,
                threshold: lim.max_hotspot_changes,
                changes: hc.changes.clone(),
                summary: format!(
                    "hotspot {} touched by {} active changes (threshold {})",
                    hc.hotspot, count, lim.max_hotspot_changes
                ),
            });
        }
    }

    let mut unique_touched: BTreeSet<&str> = BTreeSet::new();
    let mut touching_changes: Vec<i64> = Vec::new();
    let mut unique_deleted: BTreeSet<&str> = BTreeSet::new();
    let mut deleting_changes: Vec<i64> = Vec::new();
    let mut core_changes: Vec<i64> = Vec::new();
    for c in changes {
        if !c.touched_paths.is_empty() {
            touching_changes.push(c.number);
            for p in &c.touched_paths {
                unique_touched.insert(p.as_str());
            }
        }
        if !c.deleted_paths.is_empty() {
            deleting_changes.push(c.number);
            for p in &c.deleted_paths {
                unique_deleted.insert(p.as_str());
            }
        }
        if !c.core_paths.is_empty() {
            core_changes.push(c.number);
        }
    }
    touching_changes.sort_unstable();
    deleting_changes.sort_unstable();
    core_changes.sort_unstable();

    let touched_count = unique_touched.len() as u64;
    if touched_count > lim.max_active_touched_paths {
        alerts.push(BudgetThresholdAlert {
            kind: BudgetAlertKind::CumulativeTouchedPaths {},
            target: "repo".to_string(),
            current: touched_count,
            threshold: lim.max_active_touched_paths,
            changes: touching_changes,
            summary: format!(
                "active changes touch {touched_count} distinct paths (threshold {})",
                lim.max_active_touched_paths
            ),
        });
    }

    let deleted_count = unique_deleted.len() as u64;
    if deleted_count > lim.max_active_deletions {
        alerts.push(BudgetThresholdAlert {
            kind: BudgetAlertKind::CumulativeDeletions {},
            target: "repo".to_string(),
            current: deleted_count,
            threshold: lim.max_active_deletions,
            changes: deleting_changes,
            summary: format!(
                "active changes delete {deleted_count} distinct paths (threshold {})",
                lim.max_active_deletions
            ),
        });
    }

    let core_count = core_changes.len() as u64;
    if core_count > lim.max_core_changes {
        alerts.push(BudgetThresholdAlert {
            kind: BudgetAlertKind::CoreBlastSpread {},
            target: "core_paths".to_string(),
            current: core_count,
            threshold: lim.max_core_changes,
            changes: core_changes,
            summary: format!(
                "{core_count} active changes touch core paths (threshold {})",
                lim.max_core_changes
            ),
        });
    }

    alerts
}

/// Persona-facing live gate evaluation (#32, #36).
#[derive(Debug, Clone, Default)]
pub struct PersonaGate {
    pub base_oid: String,
    pub policy_hash: String,
    pub ci_state: String,
    pub gate_reason: String,
    pub exact_attestations: Vec<Attestation>,
}

/// One failed required check in a proof gate.
#[derive(Debug, Clone)]
struct GateFailure {
    check: String,
    base_also_failed: bool,
}

/// Outcome of evaluating [`TrustedPolicy::required_checks`] against the latest
/// exact-triple attestations.
#[derive(Debug)]
enum RequiredGate {
    Passed {},
    Failed {
        missing: Vec<String>,
        failed: Vec<GateFailure>,
    },
}

fn evaluate_required_gate(required: &[String], exact: &[Attestation]) -> RequiredGate {
    let mut by_check: HashMap<String, Attestation> = HashMap::new();
    for a in exact {
        by_check.insert(a.check_id.clone(), a.clone());
    }
    let mut missing: Vec<String> = Vec::new();
    let mut failed: Vec<GateFailure> = Vec::new();
    for req in required {
        match by_check.get(req) {
            None => missing.push(req.clone()),
            Some(a) if a.verdict == AttestationVerdictKind::Pass => {}
            Some(a) => failed.push(GateFailure {
                check: req.clone(),
                base_also_failed: a.base_also_failed,
            }),
        }
    }
    if missing.is_empty() && failed.is_empty() {
        RequiredGate::Passed {}
    } else {
        RequiredGate::Failed { missing, failed }
    }
}

fn proof_gate_message(
    repo: &str,
    number: i64,
    required: &[String],
    gate: &RequiredGate,
    base_oid: &str,
    head_oid: &str,
    policy_hash: &str,
) -> String {
    let mut parts = vec![format!("repo={repo} change=#{number}")];
    parts.push(format!("required_checks=[{}]", required.join(",")));
    let mut base_also_failed = false;
    if let RequiredGate::Failed { missing, failed } = gate {
        if !missing.is_empty() {
            parts.push(format!("missing=[{}]", missing.join(",")));
        }
        if !failed.is_empty() {
            base_also_failed = failed.iter().any(|f| f.base_also_failed);
            let failed = failed
                .iter()
                .map(|f| {
                    format!(
                        "{}:non_pass(base_also_failed={})",
                        f.check, f.base_also_failed
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            parts.push(format!("failed=[{failed}]"));
        }
    }
    parts.push(format!(
        "expected=(base_oid={base_oid},head_oid={head_oid},policy_hash={policy_hash})"
    ));
    parts.push(format!("base_also_failed={base_also_failed}"));
    format!("exact proof gate not satisfied: {}", parts.join("; "))
}

/// First check whose latest exact attestation is a non-base failure.
fn first_eviction_failure(required: &[String], exact: &[Attestation]) -> Option<String> {
    for a in exact {
        if a.verdict == AttestationVerdictKind::Fail
            && !a.base_also_failed
            && (required.is_empty() || required.iter().any(|r| r == &a.check_id))
        {
            return Some(a.check_id.clone());
        }
    }
    None
}

/// Failure count at which peer self-heal transitions from `FailuresLow` to
/// `FailuresHigh` (aligning with the 600s backoff ceiling).
pub const PEER_FAILURE_HIGH_THRESHOLD: u32 = 5;

fn cairn_repo_mode(mode: graft_core::model::RepoModeKind) -> GraftReconcileGatesRepoMode {
    match mode {
        graft_core::model::RepoModeKind::Primary => GraftReconcileGatesRepoMode::Primary,
        graft_core::model::RepoModeKind::ShadowReadOnly => {
            GraftReconcileGatesRepoMode::ShadowReadOnly
        }
        graft_core::model::RepoModeKind::ShadowWriteThrough => {
            GraftReconcileGatesRepoMode::ShadowWriteThrough
        }
    }
}

fn cairn_peer_rel(relation: &PeerRelation) -> GraftReconcileGatesPeerRel {
    match relation {
        PeerRelation::EmptyBoth {} => GraftReconcileGatesPeerRel::EmptyBoth,
        PeerRelation::LocalOnly {} => GraftReconcileGatesPeerRel::LocalOnly,
        PeerRelation::PeerOnly {} => GraftReconcileGatesPeerRel::PeerOnly,
        PeerRelation::Equal {} => GraftReconcileGatesPeerRel::Equal,
        PeerRelation::LocalAhead {} => GraftReconcileGatesPeerRel::LocalAhead,
        PeerRelation::PeerAhead {} => GraftReconcileGatesPeerRel::PeerAhead,
        PeerRelation::Diverged { .. } => GraftReconcileGatesPeerRel::Diverged,
    }
}

/// Map consecutive peer failures into the Cairn-verified failure bucket.
#[must_use]
pub fn cairn_peer_failure_bucket(consecutive_failures: u32) -> GraftReconcileGatesFailureBucket {
    match consecutive_failures {
        0 => GraftReconcileGatesFailureBucket::FailuresNone,
        1..PEER_FAILURE_HIGH_THRESHOLD => GraftReconcileGatesFailureBucket::FailuresLow,
        _ => GraftReconcileGatesFailureBucket::FailuresHigh,
    }
}

/// Evaluate CAP-19 batch train execution through the Cairn-verified kernel.
#[must_use]
pub fn cairn_batch_execute_verdict(
    mode: graft_core::model::RepoModeKind,
    base_matches: bool,
    digest_matches: bool,
    has_spec_commit: bool,
    att: GraftReconcileGatesAttestationDecision,
    changes_fresh: bool,
) -> GraftReconcileGatesBatchExecuteVerdict {
    graft_reconcile_gates_decide_batch_execute(
        cairn_repo_mode(mode),
        base_matches,
        digest_matches,
        has_spec_commit,
        att,
        changes_fresh,
    )
}

/// Evaluate CAP-19 post-CAS saga rollback compensation via the Cairn kernel.
#[must_use]
pub fn cairn_batch_saga_outcome(
    guard_missed: bool,
    ref_reverted: bool,
    ref_at_base: bool,
) -> GraftReconcileGatesSagaOutcome {
    graft_reconcile_gates_decide_batch_saga_rollback(guard_missed, ref_reverted, ref_at_base)
}

/// Evaluate peer divergence self-heal and circuit-breaker action via Cairn.
#[must_use]
pub fn cairn_peer_self_heal_action(
    mode: graft_core::model::RepoModeKind,
    relation: &PeerRelation,
    merge_clean: bool,
    auto_heal_enabled: bool,
    consecutive_failures: u32,
) -> GraftReconcileGatesPeerHealAction {
    graft_reconcile_gates_decide_peer_self_heal(
        cairn_repo_mode(mode),
        cairn_peer_rel(relation),
        merge_clean,
        auto_heal_enabled,
        cairn_peer_failure_bucket(consecutive_failures),
    )
}

fn effective_peer_heal_relation(status: &PeerStatus) -> PeerRelation {
    if matches!(status.state, PeerSyncState::Diverged {}) && status.diverged_change_number > 0 {
        if matches!(status.relation, PeerRelation::Diverged { .. }) {
            status.relation.clone()
        } else {
            PeerRelation::Diverged {
                merge_base: String::new(),
            }
        }
    } else if matches!(status.relation, PeerRelation::Diverged { .. }) {
        PeerRelation::Equal {}
    } else {
        status.relation.clone()
    }
}

/// Classify a peer-reconciliation action through the Cairn-verified kernel.
#[must_use]
pub fn peer_reconcile_action(
    mode: graft_core::model::RepoModeKind,
    relation: &PeerRelation,
) -> GraftReconcileGatesReconcileAction {
    graft_reconcile_gates_decide_peer_reconcile(cairn_repo_mode(mode), cairn_peer_rel(relation))
}

/// Build a [`graft_core::model::MainDriftVerdict`] through the Cairn-verified kernel.
#[must_use]
pub fn main_drift_verdict_from(
    same_base: bool,
    prev_is_zero: bool,
    prev_is_ancestor: bool,
    paths_complete: bool,
    overlap: Vec<String>,
    unverifiable_reason: &str,
) -> graft_core::model::MainDriftVerdict {
    use graft_core::model::MainDriftVerdict;
    match graft_reconcile_gates_decide_main_drift(
        same_base,
        prev_is_zero,
        prev_is_ancestor,
        paths_complete,
        !overlap.is_empty(),
    ) {
        GraftReconcileGatesDriftClass::Unchanged => MainDriftVerdict::Unchanged {},
        GraftReconcileGatesDriftClass::DisjointClean => MainDriftVerdict::DisjointClean {},
        GraftReconcileGatesDriftClass::Overlapping => MainDriftVerdict::Overlapping {
            overlapping_paths: overlap,
        },
        GraftReconcileGatesDriftClass::Unverifiable => MainDriftVerdict::Unverifiable {
            reason: unverifiable_reason.to_string(),
        },
    }
}

/// Evaluate the exact-triple attestation gate through the Cairn-verified kernel.
#[must_use]
pub fn attestation_gate_decision(
    required: &[String],
    exact: &[Attestation],
) -> GraftReconcileGatesAttestationDecision {
    let has_required_checks = !required.is_empty();
    let any_non_base_fail = first_eviction_failure(required, exact).is_some();
    let all_exact_pass = if has_required_checks {
        matches!(
            evaluate_required_gate(required, exact),
            RequiredGate::Passed {}
        )
    } else {
        let mut saw_pass = false;
        let mut saw_fail = false;
        for a in exact {
            match a.verdict {
                AttestationVerdictKind::Fail => saw_fail = true,
                AttestationVerdictKind::Pass => saw_pass = true,
                AttestationVerdictKind::Pending | AttestationVerdictKind::InfraError => {}
            }
        }
        saw_pass && !saw_fail
    };
    graft_reconcile_gates_decide_attestation_gate(
        has_required_checks,
        all_exact_pass,
        any_non_base_fail,
    )
}

/// Whether a train slot may land: every required check passes; with no
/// required checks, at least one Pass and zero Fail exact attestations.
fn slot_passes(required: &[String], exact: &[Attestation]) -> bool {
    attestation_gate_decision(required, exact) == GraftReconcileGatesAttestationDecision::Pass
}

/// Build the Persona CI state + reason from live exact-triple attestations.
fn persona_gate_from(
    required: &[String],
    exact: &[Attestation],
    policy_hash: &str,
    base_oid: &str,
) -> PersonaGate {
    let mut by_check: HashMap<&str, &Attestation> = HashMap::new();
    for a in exact {
        by_check.insert(a.check_id.as_str(), a);
    }
    let mut reasons: Vec<String> = Vec::new();
    let mut ci_state;

    if required.is_empty() {
        if exact.is_empty() {
            ci_state = "unknown".to_string();
        } else {
            ci_state = "passed".to_string();
            for a in exact {
                if a.verdict == AttestationVerdictKind::Fail && !a.base_also_failed {
                    ci_state = "failed".to_string();
                }
                if a.verdict == AttestationVerdictKind::InfraError {
                    ci_state = "pending".to_string();
                }
            }
            for a in exact
                .iter()
                .filter(|a| a.verdict == AttestationVerdictKind::Fail)
            {
                reasons.push(format!(
                    "{}=fail(base_also_failed={})",
                    a.check_id, a.base_also_failed
                ));
            }
        }
    } else {
        let mut missing: Vec<String> = Vec::new();
        let mut failed: Vec<String> = Vec::new();
        let mut base_also_failed = false;
        for req in required {
            match by_check.get(req.as_str()) {
                None => missing.push(req.clone()),
                Some(a) if a.verdict == AttestationVerdictKind::Pass => {}
                Some(a) => {
                    failed.push(format!("{}={}", req, a.verdict.as_str()));
                    if a.base_also_failed {
                        base_also_failed = true;
                    }
                }
            }
        }
        ci_state = if !failed.is_empty() {
            "failed".to_string()
        } else if !missing.is_empty() {
            "pending".to_string()
        } else {
            "passed".to_string()
        };
        if !missing.is_empty() {
            reasons.push(format!("missing=[{}]", missing.join(",")));
        }
        if !failed.is_empty() {
            reasons.push(format!("failed=[{}]", failed.join(",")));
        }
        if base_also_failed {
            reasons.push("base_also_failed=true".to_string());
        }
    }

    PersonaGate {
        base_oid: base_oid.to_string(),
        policy_hash: policy_hash.to_string(),
        ci_state,
        gate_reason: reasons.join("; "),
        exact_attestations: exact.to_vec(),
    }
}

/// A zero-valued principal (Go zero `model.Principal`).
#[must_use]
pub fn zero_principal() -> Principal {
    Principal {
        kind: PrincipalKind::Human,
        login: String::new(),
        agent_id: String::new(),
        machine_id: String::new(),
        session_id: String::new(),
        role: None,
    }
}

/// A zero-valued mergeability with the unchecked kind.
#[must_use]
pub fn zero_mergeability() -> Mergeability {
    Mergeability {
        kind: MergeabilityKind::Unchecked,
        base_oid: String::new(),
        head_oid: String::new(),
        result_tree_oid: String::new(),
        conflict_paths: Vec::new(),
        mechanical_only: false,
        reason: String::new(),
    }
}

/// A zero-valued [`Change`] with the required nested structs populated.
#[must_use]
pub fn zero_change() -> Change {
    Change {
        number: 0,
        change_id: String::new(),
        title: String::new(),
        source_ref: String::new(),
        target_branch: String::new(),
        base_oid: String::new(),
        head_oid: String::new(),
        state: ChangeStateKind::Open,
        draft: false,
        author: zero_principal(),
        claim_issue: String::new(),
        touched_paths: Vec::new(),
        deleted_paths: Vec::new(),
        blast_modules: Vec::new(),
        core_paths: Vec::new(),
        hotspot_hits: Vec::new(),
        protected_hits: Vec::new(),
        mergeability: zero_mergeability(),
        train_position: 0,
        speculative_tree_oid: String::new(),
        speculative_commit_oid: String::new(),
        train_evicted_head_oid: String::new(),
        merged_commit_oid: String::new(),
        upstream_url: String::new(),
        upstream_pr_number: 0,
        updated_at: timex::now(),
    }
}

/// Minimal shadow status used when no prior status exists and an error is
/// being recorded.
#[must_use]
pub fn fallback_shadow_status(cfg: &RepoConfig) -> ShadowStatus {
    ShadowStatus::empty_for(cfg)
}

pub use graft_core::model::is_hidden_ref;

/// Resolve the repository's `HEAD` symref target from the co-located Data
/// Plane bare repo, falling back to `cfg.default_branch`. Returns `None` when
/// unknown so `HEAD`-based revisions fail closed.
#[must_use]
pub fn repo_head_target(cp: &ControlPlane, cfg: &RepoConfig) -> Option<String> {
    let head_file = cp
        .store
        .data_dir()
        .join("dp-repos")
        .join(&cfg.owner)
        .join(&cfg.name)
        .join("repo.git")
        .join("HEAD");
    if let Ok(raw) = std::fs::read_to_string(head_file)
        && let Some(line) = raw.lines().next()
        && let Some(target) = line.trim().strip_prefix("ref:")
    {
        let target = target.trim();
        if !target.is_empty() {
            return Some(target.to_string());
        }
    }
    let branch = cfg.default_branch.trim();
    if branch.is_empty() {
        None
    } else if branch.starts_with("refs/") {
        Some(branch.to_string())
    } else {
        Some(format!("refs/heads/{branch}"))
    }
}

/// True when a user-supplied revision expression (such as `refs/graft/x`,
/// `graft/x`, `refs/heads/artifacts/x`, `artifacts/x`, or `...~1` / `...^{tree}`)
/// names a ref hidden in the default view (#19).
#[must_use]
pub fn is_hidden_revision(rev: &str, hide_prefixes: &[String]) -> bool {
    is_hidden_revision_with_head(rev, hide_prefixes, None)
}

/// Like [`is_hidden_revision`], resolving `HEAD` / `@` against the repository's
/// HEAD symref target (failing closed when the target is unknown). Reflog
/// suffixes are split on `@{` so valid ref names containing `@` are preserved.
#[must_use]
pub fn is_hidden_revision_with_head(
    rev: &str,
    hide_prefixes: &[String],
    head_target: Option<&str>,
) -> bool {
    let trimmed = rev.trim().trim_start_matches('/');
    if trimmed.is_empty() || uses_upstream_shorthand(trimmed) {
        return true;
    }
    let mut base = trimmed;
    if let Some(idx) = base.find("@{") {
        base = &base[..idx];
    }
    base = base.split(['^', '~', ':']).next().unwrap_or(base);
    if base.is_empty() {
        return true;
    }
    if base == "@" || base == "HEAD" {
        return match head_target {
            Some(target) if !target.is_empty() => is_hidden_ref(target, hide_prefixes),
            _ => true,
        };
    }
    if base.starts_with("refs/") {
        return is_hidden_ref(base, hide_prefixes);
    }
    is_hidden_ref(&format!("refs/{base}"), hide_prefixes)
        || is_hidden_ref(&format!("refs/heads/{base}"), hide_prefixes)
        || is_hidden_ref(&format!("refs/tags/{base}"), hide_prefixes)
        || is_hidden_ref(&format!("refs/remotes/{base}"), hide_prefixes)
        || is_hidden_ref(&format!("refs/remotes/{base}/HEAD"), hide_prefixes)
}

/// True when a `refs/for/<target>` or change `target_branch` names a hidden
/// branch or internal namespace.
fn is_hidden_target_branch(target: &str, hide_prefixes: &[String]) -> bool {
    let trimmed = target.trim();
    is_hidden_revision(trimmed, hide_prefixes)
        || is_hidden_ref(&format!("refs/heads/{trimmed}"), hide_prefixes)
}

enum GithubPrLookup {
    Found(Box<GithubPR>),
    NotFound {},
}

struct ReconciledDisappearedPrs {
    evicted_open_prs: HashSet<i64>,
    not_found_prs: HashSet<i64>,
}

/// Reference list helper used by the HTTP refs endpoint.
#[must_use]
pub fn filter_refs(refs: Vec<Ref>, hide_prefixes: &[String], show_all: bool) -> Vec<Ref> {
    refs.into_iter()
        .filter(|r| show_all || !is_hidden_ref(&r.name, hide_prefixes))
        .collect()
}

fn is_protected_branch_status_rejection(err: &str) -> bool {
    let lower = err.to_ascii_lowercase();
    lower.contains("gh006")
        || lower.contains("protected branch")
        || lower.contains("required status check")
}

fn peer_stage_grace_secs() -> i64 {
    std::env::var("GRAFT_PEER_STAGE_GRACE_SECS")
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|&n| n >= 0)
        .unwrap_or(5400)
}

fn peer_failed_backoff(consecutive_failures: u32) -> Duration {
    match cairn_peer_failure_bucket(consecutive_failures) {
        GraftReconcileGatesFailureBucket::FailuresNone => Duration::from_secs(60),
        GraftReconcileGatesFailureBucket::FailuresLow => {
            let shift = consecutive_failures.saturating_sub(1).min(3);
            Duration::from_secs(60u64.saturating_mul(1u64 << shift))
        }
        GraftReconcileGatesFailureBucket::FailuresHigh => Duration::from_secs(600),
    }
}

fn peer_poll_interval(cp: &ControlPlane, base_interval: Duration) -> Duration {
    let now_s = timex::now().unix_seconds();
    let mut best: Option<Duration> = None;
    for cfg in cp.store.list_repos() {
        if cfg.mode != graft_core::model::RepoModeKind::Primary || cfg.upstream_url.is_empty() {
            continue;
        }
        let cand = match cp.store.get_peer_status(&cfg.owner, &cfg.name) {
            Ok(Some(st)) => match st.state {
                PeerSyncState::PendingPush {} if st.staged_oid.is_empty() => {
                    Duration::from_secs(5).min(base_interval)
                }
                PeerSyncState::PendingPush {} => {
                    let age = st
                        .staged_at
                        .as_ref()
                        .map_or(0, |t| now_s.saturating_sub(t.unix_seconds()));
                    let staged = if age < 120 {
                        Duration::from_secs(15)
                    } else if age < 600 {
                        Duration::from_secs(30)
                    } else {
                        Duration::from_secs(60)
                    };
                    staged.min(base_interval)
                }
                PeerSyncState::Failed {} => match cairn_peer_self_heal_action(
                    cfg.mode,
                    &st.relation,
                    false,
                    false,
                    st.consecutive_failures,
                ) {
                    GraftReconcileGatesPeerHealAction::EscalateCircuitOpen => {
                        Duration::from_secs(600)
                    }
                    _ => peer_failed_backoff(st.consecutive_failures),
                },
                _ => base_interval,
            },
            _ => base_interval,
        };
        best = Some(best.map_or(cand, |cur| cur.min(cand)));
    }
    best.unwrap_or(base_interval)
}

#[cfg(test)]
mod wave1_tests {
    use super::*;
    use crate::store::reconcile_github_sync_numbers;
    use graft_core::wire::DiffResponse;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    struct DummyDp {
        clean_merge: bool,
    }

    impl DataPlaneClient for DummyDp {
        fn ensure_repo(&self, _req: EnsureRepoRequest) -> Result<(), RpcError> {
            Ok(())
        }
        fn resolve_ref(
            &self,
            _req: ResolveRefRequest,
        ) -> Result<graft_core::wire::ResolveRefResponse, RpcError> {
            Ok(graft_core::wire::ResolveRefResponse {
                found: false,
                oid: String::new(),
            })
        }
        fn list_refs(&self, _req: RepoKey) -> Result<Vec<Ref>, RpcError> {
            Ok(Vec::new())
        }
        fn read_blob(
            &self,
            _req: ReadBlobRequest,
        ) -> Result<graft_core::wire::ReadBlobResponse, RpcError> {
            Ok(graft_core::wire::ReadBlobResponse {
                found: false,
                content: String::new(),
            })
        }
        fn read_blob_preview(
            &self,
            _req: graft_core::wire::ReadBlobPreviewRequest,
        ) -> Result<graft_core::wire::ReadBlobPreviewResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn read_git_blob(
            &self,
            _req: graft_core::wire::ReadGitBlobRequest,
        ) -> Result<graft_core::wire::ReadGitBlobResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn list_tree(
            &self,
            _req: graft_core::wire::ListTreeRequest,
        ) -> Result<graft_core::wire::ListTreeResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn list_commits(
            &self,
            _req: graft_core::wire::ListCommitsRequest,
        ) -> Result<graft_core::wire::ListCommitsResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn patch_diff(
            &self,
            _req: graft_core::wire::PatchDiffRequest,
        ) -> Result<graft_core::wire::PatchDiffResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn diff(&self, _req: DiffRequest) -> Result<DiffResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn commit_info(
            &self,
            _req: CommitInfoRequest,
        ) -> Result<graft_core::wire::CommitMeta, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn batch_merge_tree(
            &self,
            req: BatchMergeTreeRequest,
        ) -> Result<graft_core::wire::BatchMergeTreeResponse, RpcError> {
            if !self.clean_merge {
                return Err(RpcError::Internal("unused".into()));
            }
            Ok(graft_core::wire::BatchMergeTreeResponse {
                results: req
                    .jobs
                    .iter()
                    .map(|_| MergeTreeResult {
                        clean: true,
                        tree_oid: "f".repeat(40),
                        conflict_paths: Vec::new(),
                        error: String::new(),
                        auto_resolved_paths: Vec::new(),
                    })
                    .collect(),
            })
        }
        fn scan_quarantine(
            &self,
            _req: ScanRequest,
        ) -> Result<graft_core::wire::ScanResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn update_ref(&self, _req: UpdateRefRequest) -> Result<(), RpcError> {
            Ok(())
        }
        fn land(&self, _req: LandRequest) -> Result<graft_core::wire::LandResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn commit_tree(
            &self,
            _req: CommitTreeRequest,
        ) -> Result<graft_core::wire::CommitTreeResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn shadow_fetch(
            &self,
            _req: ShadowFetchRequest,
        ) -> Result<graft_core::wire::ShadowFetchResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn push_upstream(
            &self,
            _req: UpstreamPushRequest,
        ) -> Result<graft_core::wire::UpstreamPushResponse, RpcError> {
            Ok(graft_core::wire::UpstreamPushResponse {
                pushed: true,
                message: String::new(),
            })
        }
        fn probe_peer_ref(
            &self,
            _req: PeerProbeRequest,
        ) -> Result<graft_core::wire::PeerProbeResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn sync_peer(
            &self,
            _req: graft_core::wire::PeerSyncRequest,
        ) -> Result<graft_core::wire::PeerSyncResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn maintain(
            &self,
            _req: MaintainRequest,
        ) -> Result<graft_core::wire::MaintainResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn put_artifact(
            &self,
            _owner: &str,
            _name: &str,
            _filename: &str,
            _content_type: &str,
            _change_num: i64,
            _data: &[u8],
        ) -> Result<graft_core::model::ArtifactMeta, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn get_artifact(
            &self,
            _owner: &str,
            _name: &str,
            _digest: &str,
        ) -> Result<(Vec<u8>, graft_core::model::ArtifactMeta), RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn write_cob(
            &self,
            _req: graft_core::wire::COBWriteRequest,
        ) -> Result<graft_core::wire::COBWriteResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn list_cobs(
            &self,
            _req: graft_core::wire::COBListRequest,
        ) -> Result<graft_core::wire::COBListResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn ingest_bundle(
            &self,
            _req: graft_core::wire::SpawnBundleIngestDPRequest,
        ) -> Result<graft_core::wire::SpawnBundleIngestDPResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
        fn apply_failover(
            &self,
            _req: graft_core::wire::FailoverRequest,
        ) -> Result<graft_core::wire::FailoverResponse, RpcError> {
            Err(RpcError::Internal("unused".into()))
        }
    }

    fn temp_cp(label: &str) -> (std::path::PathBuf, ControlPlane) {
        let mut dir = std::env::temp_dir();
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("graft-cp-w1-{label}-{}-{ns}", std::process::id()));
        let store = Arc::new(Store::open(&dir).unwrap());
        let cp = ControlPlane::new(
            store,
            Arc::new(DummyDp { clean_merge: false }),
            "",
            "all-in-one",
        );
        (dir, cp)
    }

    #[test]
    fn peer_poll_interval_backs_off_staged_and_failed_peers() {
        let (dir, cp) = temp_cp("backoff");
        let mut cfg = RepoConfig::new(
            "thinkseek",
            "demo",
            Some("https://github.com/thinkseek/demo.git".into()),
        );
        cfg.mode = graft_core::model::RepoModeKind::Primary;
        cp.store.create_repo(cfg).unwrap();
        let base = Duration::from_secs(120);

        // Fresh unstaged PendingPush -> 5s fast poll.
        let mut st = PeerStatus {
            repo: "thinkseek/demo".into(),
            branch: "main".into(),
            state: PeerSyncState::PendingPush {},
            ..PeerStatus::default()
        };
        cp.store
            .update_peer_status_and_metrics("thinkseek", "demo", st.clone(), |_| {})
            .unwrap();
        assert_eq!(peer_poll_interval(&cp, base), Duration::from_secs(5));

        // Freshly staged (<120s) -> 15s backoff.
        st.staged_oid = "a".repeat(40);
        st.staged_at = Some(timex::now());
        cp.store
            .update_peer_status_and_metrics("thinkseek", "demo", st.clone(), |_| {})
            .unwrap();
        assert_eq!(peer_poll_interval(&cp, base), Duration::from_secs(15));

        // Failed state -> 60s gentle retry.
        st.state = PeerSyncState::Failed {};
        cp.store
            .update_peer_status_and_metrics("thinkseek", "demo", st, |_| {})
            .unwrap();
        assert_eq!(peer_poll_interval(&cp, base), Duration::from_secs(60));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn peer_poll_interval_exponential_failed_backoff_and_pending_push_priority() {
        let (dir, cp) = temp_cp("exp-backoff");
        let base = Duration::from_secs(120);
        let mut cfg = RepoConfig::new("org", "fail", Some("https://example.com/fail.git".into()));
        cfg.mode = graft_core::model::RepoModeKind::Primary;
        cp.store.create_repo(cfg).unwrap();
        for (cf, expected) in [
            (0, 60),
            (1, 60),
            (2, 120),
            (3, 240),
            (4, 480),
            (5, 600),
            (10, 600),
        ] {
            let st = PeerStatus {
                repo: "org/fail".into(),
                branch: "main".into(),
                state: PeerSyncState::Failed {},
                consecutive_failures: cf,
                ..PeerStatus::default()
            };
            cp.store
                .update_peer_status_and_metrics("org", "fail", st, |_| {})
                .unwrap();
            assert_eq!(
                peer_poll_interval(&cp, base),
                Duration::from_secs(expected),
                "cf={cf}"
            );
        }
        let mut healthy = RepoConfig::new("org", "ok", Some("https://example.com/ok.git".into()));
        healthy.mode = graft_core::model::RepoModeKind::Primary;
        cp.store.create_repo(healthy).unwrap();
        cp.store
            .update_peer_status_and_metrics(
                "org",
                "ok",
                PeerStatus {
                    repo: "org/ok".into(),
                    branch: "main".into(),
                    state: PeerSyncState::Synced {},
                    ..PeerStatus::default()
                },
                |_| {},
            )
            .unwrap();
        assert_eq!(peer_poll_interval(&cp, base), base);
        cp.store
            .update_peer_status_and_metrics(
                "org",
                "ok",
                PeerStatus {
                    repo: "org/ok".into(),
                    branch: "main".into(),
                    state: PeerSyncState::PendingPush {},
                    ..PeerStatus::default()
                },
                |_| {},
            )
            .unwrap();
        assert_eq!(peer_poll_interval(&cp, base), Duration::from_secs(5));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fleet_train_summary_idle_fast_path_and_org_rbac_filter() {
        let (dir, cp) = temp_cp("fleet-idle");
        let oid = "a".repeat(40);
        for (o, r, st, cf) in [
            ("org-a", "alpha", PeerSyncState::Synced {}, 0),
            ("org-b", "beta", PeerSyncState::Diverged {}, 0),
            ("org-b", "gamma", PeerSyncState::Failed {}, 3),
        ] {
            let mut cfg = RepoConfig::new(o, r, Some(format!("https://example.com/{r}.git")));
            cfg.mode = graft_core::model::RepoModeKind::Primary;
            cp.store.create_repo(cfg).unwrap();
            cp.store
                .update_peer_status_and_metrics(
                    o,
                    r,
                    PeerStatus {
                        repo: format!("{o}/{r}"),
                        branch: "main".into(),
                        state: st,
                        local_oid: oid.clone(),
                        consecutive_failures: cf,
                        ..PeerStatus::default()
                    },
                    |_| {},
                )
                .unwrap();
        }
        let all = cp.fleet_train_summary(None, |_, _| true);
        assert_eq!(all.total_repos, 3);
        assert_eq!(all.repos_with_open_changes, 0);
        assert_eq!(all.diverged_peers, 1);
        assert_eq!(all.unhealthy_peers, 2);
        assert_eq!(all.repos[0].base_oid, oid);
        let org_b = cp.fleet_train_summary(Some("org-b"), |o, r| o == "org-b" && r == "beta");
        assert_eq!(org_b.org.as_deref(), Some("org-b"));
        assert_eq!(org_b.total_repos, 1);
        assert_eq!(org_b.diverged_peers, 1);
        assert_eq!(org_b.unhealthy_peers, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn heal_diverged_peer_fail_closed_guards() {
        let (dir, cp) = temp_cp("heal-guards");
        cp.store
            .create_repo(RepoConfig::new(
                "org",
                "shadow",
                Some("https://example.com/s.git".into()),
            ))
            .unwrap();
        assert!(matches!(
            cp.heal_diverged_peer("org", "shadow", "maint"),
            Err(CpError::Invalid(_))
        ));
        let mut pri = RepoConfig::new("org", "pri", Some("https://example.com/p.git".into()));
        pri.mode = graft_core::model::RepoModeKind::Primary;
        cp.store.create_repo(pri).unwrap();
        cp.store
            .update_peer_status_and_metrics(
                "org",
                "pri",
                PeerStatus {
                    repo: "org/pri".into(),
                    branch: "main".into(),
                    state: PeerSyncState::Synced {},
                    ..PeerStatus::default()
                },
                |_| {},
            )
            .unwrap();
        assert!(matches!(
            cp.heal_diverged_peer("org", "pri", "maint"),
            Err(CpError::Conflict(_))
        ));
        let mut ch = zero_change();
        ch.change_id = "peer-diverged-deadbeef".into();
        ch.head_oid = "1".repeat(40);
        ch.state = ChangeStateKind::Closed;
        let saved = cp.store.upsert_change("org", "pri", ch).unwrap();
        cp.store
            .update_peer_status_and_metrics(
                "org",
                "pri",
                PeerStatus {
                    repo: "org/pri".into(),
                    branch: "main".into(),
                    state: PeerSyncState::Diverged {},
                    diverged_change_number: saved.number,
                    last_diverged_peer_oid: "2".repeat(40),
                    ..PeerStatus::default()
                },
                |_| {},
            )
            .unwrap();
        assert!(matches!(
            cp.heal_diverged_peer("org", "pri", "maint"),
            Err(CpError::Conflict(_))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_github_commit_status_escalates_staged_peer_immediately() {
        if !crate::github::test_require_local_upstream_opt_in() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            if let Ok((mut s, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                let body = r#"{"state":"failure","total_count":1,"statuses":[{"context":"n252/verify","state":"failure","description":"unit test failed"}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes());
            }
        });

        let (dir, mut cp) = temp_cp("ghfail");
        cp.github_api_base = format!("http://{mock_addr}");
        let mut cfg = RepoConfig::new(
            "thinkseek",
            "spawn",
            Some("https://github.com/thinkseek/spawn.git".into()),
        );
        cfg.mode = graft_core::model::RepoModeKind::Primary;
        cp.store.create_repo(cfg.clone()).unwrap();
        let sha = "b".repeat(40);
        let st = PeerStatus {
            repo: "thinkseek/spawn".into(),
            peer_url: cfg.upstream_url.clone(),
            branch: "main".into(),
            state: PeerSyncState::PendingPush {},
            staged_oid: sha.clone(),
            staged_at: Some(timex::now()),
            ..PeerStatus::default()
        };
        let out = cp
            .handle_peer_push_rejected(
                &cfg,
                "main",
                &sha,
                st,
                "remote: error: GH006: Protected branch update failed",
            )
            .unwrap();
        srv.join().unwrap();

        assert_eq!(out.state, PeerSyncState::Failed {});
        assert_eq!(out.consecutive_failures, 1);
        assert!(
            out.last_error.contains("n252/verify=failure"),
            "last_error: {}",
            out.last_error
        );
        let metrics = cp.daemon_metrics();
        assert_eq!(metrics.unhealthy_peers, vec!["thinkseek/spawn".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_cache_key_invalidates_on_required_checks_and_exclude_globs() {
        let (dir, cp) = temp_cp("polcache");
        let base_oid = "c".repeat(40);
        let mut cfg = RepoConfig::new("thinkseek", "pol", None);
        let tp1 = cp.load_trusted_policy(&cfg, &base_oid, &[]);
        cfg.required_checks = vec!["spawn-gate".into()];
        cfg.scan_exclude_globs = vec!["tests/**".into()];
        let tp2 = cp.load_trusted_policy(&cfg, &base_oid, &[]);
        assert_ne!(tp1.policy_hash, tp2.policy_hash);
        assert_eq!(tp2.required_checks, vec!["spawn-gate".to_string()]);
        assert_eq!(tp2.scan_exclude_globs, vec!["tests/**".to_string()]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn policy_cache_evicts_single_lru_entry_at_capacity_without_flush_all() {
        let (dir, cp) = temp_cp("polcache-lru");
        let cfg = RepoConfig::new("thinkseek", "lru", None);
        // Start at 1 because ZERO_OID (0) is intentionally non-cacheable.
        let make_oid = |i: usize| format!("{i:040x}");

        for i in 1..=POLICY_CACHE_MAX_ENTRIES {
            let _ = cp.load_trusted_policy(&cfg, &make_oid(i), &[]);
        }
        assert_eq!(
            cp.policy_cache.lock().unwrap().len(),
            POLICY_CACHE_MAX_ENTRIES
        );

        // Touch entry #1 so entry #2 becomes the sole least-recently-used key.
        let _ = cp.load_trusted_policy(&cfg, &make_oid(1), &[]);
        // Inserting entry #1,025 must evict only entry #2, not clear all 1,024.
        let _ = cp.load_trusted_policy(&cfg, &make_oid(POLICY_CACHE_MAX_ENTRIES + 1), &[]);

        let cache = cp.policy_cache.lock().unwrap();
        assert_eq!(cache.len(), POLICY_CACHE_MAX_ENTRIES);
        assert!(cache.entries.keys().any(|k| k.base_oid == make_oid(1)));
        assert!(!cache.entries.keys().any(|k| k.base_oid == make_oid(2)));
        assert!(cache.entries.keys().any(|k| k.base_oid == make_oid(3)));
        assert!(
            cache
                .entries
                .keys()
                .any(|k| k.base_oid == make_oid(POLICY_CACHE_MAX_ENTRIES + 1))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn intersect_sorted_capped_truncates_deterministically() {
        let paths: Vec<String> = (0..400).map(|i| format!("dir/file_{i:04}.rs")).collect();
        let a: HashSet<&str> = paths.iter().map(String::as_str).collect();
        let b: HashSet<&str> = paths.iter().map(String::as_str).collect();
        let shared = intersect_sorted_capped(&a, &b, MAX_RADAR_SHARED_PATHS);
        assert_eq!(shared.len(), MAX_RADAR_SHARED_PATHS);
        assert_eq!(shared[0], "dir/file_0000.rs");
        assert_eq!(shared[MAX_RADAR_SHARED_PATHS - 1], "dir/file_0255.rs");
    }

    #[test]
    fn dangling_needle_matching_respects_identifier_boundaries_and_utf8() {
        let needles = deleted_path_needles("src/legacy_token.rs");
        assert!(
            needles
                .path_needles
                .contains(&"src/legacy_token.rs".to_string())
        );
        assert!(
            needles
                .path_needles
                .contains(&"src/legacy_token".to_string())
        );
        assert!(needles.local_needles.contains(&"legacy_token".to_string()));
        assert!(blob_references_needle(
            "// 中文注释\nuse crate::legacy_token::verify;\n",
            "legacy_token"
        ));
        assert!(!blob_references_needle(
            "let legacy_token_v2 = true;\n",
            "legacy_token"
        ));
        assert!(same_module_scope("src/legacy_token.rs", "src/consumer.rs"));
        assert!(compatible_stem_lang(
            "src/legacy_token.rs",
            "src/consumer.rs"
        ));
        assert!(!same_module_scope("src/legacy_token.rs", "notes.md"));
        assert!(!compatible_stem_lang("src/legacy_token.rs", "notes.md"));

        // Generic stems like index/mod must not match arbitrary words.
        let generic = deleted_path_needles("src/mod.rs");
        assert!(generic.local_needles.is_empty());
        assert!(!generic.path_needles.contains(&"mod".to_string()));

        // Go package files emit no bare local stems and never cross-match other languages.
        for del_path in [
            "server/internal/modules/lark/larksync/client.go",
            "server/internal/modules/lark/larksync/content.go",
        ] {
            let n = deleted_path_needles(del_path);
            assert!(
                n.local_needles.is_empty(),
                "{del_path} must emit no local needles"
            );
            assert!(
                !n.path_needles
                    .iter()
                    .any(|x| x == "client" || x == "client.go")
            );
            assert!(
                !n.path_needles
                    .iter()
                    .any(|x| x == "content" || x == "content.go")
            );
            for (ref_path, body) in [
                (
                    "apple/PersonaTests/ChatTimelineU7Tests.swift",
                    "let client = MockClient(); let content = \"hi\"",
                ),
                (
                    "extensions/freshrss/actions.go",
                    "func fetch(client *http.Client, content string) {}",
                ),
                (
                    "extensions/youtrack/json_strict.go",
                    "var content = decode(client)",
                ),
                (
                    "scripts/extensions/test-index.py",
                    "def test_client_content(client, content): pass",
                ),
            ] {
                let path_hit = n
                    .path_needles
                    .iter()
                    .any(|s| blob_references_needle(body, s));
                let local_hit = !n.local_needles.is_empty()
                    && same_module_scope(del_path, ref_path)
                    && compatible_stem_lang(del_path, ref_path)
                    && n.local_needles
                        .iter()
                        .any(|s| blob_references_needle(body, s));
                assert!(
                    !path_hit && !local_hit,
                    "false positive {del_path} -> {ref_path}"
                );
            }
        }

        // Full relative paths match across directories (e.g. CI scripts).
        let script_n = deleted_path_needles("scripts/helper/deploy_v1.sh");
        assert!(
            script_n.path_needles.iter().any(|s| blob_references_needle(
                "run: bash scripts/helper/deploy_v1.sh --prod\n",
                s
            ))
        );

        // Non-generic tail matches relative TS imports cleanly.
        let ts_n = deleted_path_needles("web/src/lib/legacyAuth.ts");
        assert!(
            ts_n.path_needles
                .iter()
                .any(|s| blob_references_needle("import { check } from '../lib/legacyAuth';\n", s))
        );
    }

    #[test]
    fn normalize_public_git_ref_accepts_heads_tags_and_rejects_internal_or_traversal() {
        assert_eq!(
            normalize_public_git_ref("heads/feat/issue-19").unwrap(),
            "refs/heads/feat/issue-19"
        );
        assert_eq!(
            normalize_public_git_ref("refs/tags/v1.0.0").unwrap(),
            "refs/tags/v1.0.0"
        );
        for bad in [
            "refs/graft/cob/1",
            "refs/pull/1/head",
            "refs/changes/1/head",
            "HEAD",
            "heads/../tags/x",
            "heads/bad..ref",
            "heads/foo.lock",
            "heads/a b",
            "heads/",
        ] {
            assert!(
                normalize_public_git_ref(bad).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn hidden_revision_blocks_graft_and_configured_prefixes_across_shorthands() {
        let hide = vec![
            "refs/heads/artifacts/".to_string(),
            "refs/pull/".to_string(),
        ];
        for hidden in [
            "refs/graft/audit-secret",
            "graft/audit-secret",
            "refs/graft/audit-secret~1",
            "refs/heads/artifacts/hidden",
            "heads/artifacts/hidden",
            "artifacts/hidden",
            "refs/heads/artifacts/hidden^{tree}",
            "refs/pull/12/head",
            "pull/12/head",
        ] {
            assert!(
                is_hidden_revision(hidden, &hide),
                "must treat {hidden:?} as hidden"
            );
        }
        for public in [
            "main",
            "refs/heads/main",
            "feat/api-ref",
            "0123456789abcdef0123456789abcdef01234567",
        ] {
            assert!(
                !is_hidden_revision(public, &hide),
                "must allow public revision {public:?}"
            );
        }
        // Remote-tracking shorthands and HEAD candidates are covered too.
        let remote_hide = vec!["refs/remotes/origin/hidden/".to_string()];
        for hidden in [
            "origin/hidden/topic",
            "refs/remotes/origin/hidden/topic",
            "origin/hidden/topic~1",
        ] {
            assert!(
                is_hidden_revision(hidden, &remote_hide),
                "remote hidden ref must be rejected: {hidden:?}"
            );
        }
        let remote_head_hide = vec!["refs/remotes/origin/HEAD".to_string()];
        assert!(
            is_hidden_revision("origin", &remote_head_hide),
            "refs/remotes/<base>/HEAD candidate must be checked"
        );
        assert!(
            !is_hidden_revision("origin/main", &remote_hide),
            "public remote-tracking rev must stay visible"
        );
        // Upstream shorthands cannot be proven visible and fail closed.
        for shorthand in [
            "@{upstream}",
            "@{u}",
            "@{push}",
            "main@{upstream}",
            "main@{u}~1",
        ] {
            assert!(
                is_hidden_revision(shorthand, &hide),
                "upstream shorthand must fail closed: {shorthand:?}"
            );
        }
        // Empty-base revision expressions (`:/regex`, `@`, `^0`, `:`) cannot
        // prove visibility and must fail closed.
        for expr in [":/HIDDENMARK", ":/refs/graft/audit", ":", "^0", "~1", "@"] {
            assert!(
                is_hidden_revision(expr, &hide),
                "empty-base revision expression must fail closed: {expr:?}"
            );
        }
    }

    #[test]
    fn hidden_revision_with_head_resolves_head_and_preserves_at_refs() {
        let hide = vec!["refs/heads/artifacts/".to_string()];
        let hidden_head = Some("refs/heads/artifacts/secret");
        let public_head = Some("refs/heads/main");
        for rev in ["HEAD", "HEAD^", "HEAD~1", "HEAD@{0}", "@", "@~1"] {
            assert!(
                is_hidden_revision_with_head(rev, &hide, hidden_head),
                "HEAD-derived rev must follow hidden HEAD target: {rev:?}"
            );
            assert!(
                !is_hidden_revision_with_head(rev, &hide, public_head),
                "HEAD-derived rev must follow public HEAD target: {rev:?}"
            );
            assert!(
                is_hidden_revision_with_head(rev, &hide, None),
                "unknown HEAD target must fail closed: {rev:?}"
            );
        }
        assert!(is_hidden_revision_with_head("HEAD", &hide, Some("")));
        // `@` inside a ref name is not a reflog separator.
        let at_hide = vec!["refs/heads/release@".to_string()];
        assert!(is_hidden_revision_with_head(
            "release@v1",
            &at_hide,
            public_head
        ));
        assert!(is_hidden_revision_with_head(
            "refs/heads/release@v1",
            &at_hide,
            public_head
        ));
        assert!(!is_hidden_revision_with_head(
            "feature@2",
            &hide,
            public_head
        ));
        assert!(is_hidden_revision_with_head(
            "artifacts/secret@{0}",
            &hide,
            public_head
        ));
    }
    #[test]
    fn evaluate_change_missing_target_branch_is_not_clean() {
        let (dir, cp) = temp_cp("ghost-branch");
        cp.create_repo(RepoConfig::new("o", "ghost", None)).unwrap();
        let mut c = zero_change();
        c.title = "ghost".into();
        c.source_ref = "refs/heads/feat".into();
        c.target_branch = "ghost-branch".into();
        c.head_oid = "h".repeat(40);
        let (evaluated, _) = cp.evaluate_change("o", "ghost", &[], c).unwrap();
        assert_eq!(evaluated.mergeability.kind, MergeabilityKind::Unchecked);
        assert!(
            evaluated.mergeability.reason.contains("ghost-branch"),
            "reason should name missing target branch: {}",
            evaluated.mergeability.reason
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn striped_locks_bound_distinct_task_keys_to_fixed_buckets() {
        fn legacy_stripe(key: &str, stripes: usize) -> usize {
            let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
            for b in key.as_bytes() {
                hash ^= u64::from(*b);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            (hash as usize) % stripes.max(1)
        }

        let locks = new_striped_locks();
        assert_eq!(locks.len(), LOCK_STRIPES);
        let mut seen = std::collections::HashSet::new();
        for i in 0..5000 {
            let key = format!("spawn-bundle:o/r:task-{i}");
            let a = striped_lock(&locks, &key);
            let b = striped_lock(&locks, &key);
            assert!(Arc::ptr_eq(&a, &b), "same key must reuse the same stripe");
            seen.insert(Arc::as_ptr(&a) as usize);
        }
        assert!(
            seen.len() <= LOCK_STRIPES,
            "distinct keys must map into bounded stripes"
        );
        let (dir, cp) = temp_cp("striped-locks");
        // Repo shadow locks are exact per coordinate: distinct repos never
        // share a mutex, and lookup is stable for the same repo.
        let mut cp_seen = std::collections::HashSet::new();
        for i in 0..64 {
            cp.store
                .create_repo(RepoConfig::new(format!("repo-{i}"), "name", None))
                .unwrap();
            let key = format!("repo-{i}/name");
            let a = cp.repo_shadow_lock(&key);
            let b = cp.repo_shadow_lock(&key);
            assert!(Arc::ptr_eq(&a, &b));
            cp_seen.insert(Arc::as_ptr(&a) as usize);
        }
        assert_eq!(cp_seen.len(), 64);

        // An attacker-chosen spawn-bundle task slug whose legacy 256-stripe
        // FNV hash collides with a victim repo must never share its lock.
        let victim = "acme/shadow";
        let legacy_victim = legacy_stripe(victim, 256);
        let colliding_task = (0..200_000)
            .map(|i| format!("spawn-bundle:attacker/repo:task-{i}"))
            .find(|key| legacy_stripe(key, 256) == legacy_victim)
            .expect("find colliding spawn task key");
        let repo_lock = cp.repo_shadow_lock(victim);
        let spawn_lock = cp.spawn_bundle_lock(&colliding_task);
        assert!(
            !Arc::ptr_eq(&repo_lock, &spawn_lock),
            "spawn-bundle lock must be isolated from repo shadow locks"
        );
        let guard = spawn_lock.lock().unwrap();
        assert!(
            repo_lock.try_lock().is_ok(),
            "holding a spawn-bundle lock must not block unrelated repo shadow work"
        );
        drop(guard);

        // Cross-repo legacy stripe collisions are also eliminated.
        let partner = (0..200_000)
            .map(|i| format!("other-{i}/repo"))
            .find(|key| legacy_stripe(key, 256) == legacy_victim)
            .expect("find colliding repo coordinate");
        assert!(!Arc::ptr_eq(
            &cp.repo_shadow_lock(victim),
            &cp.repo_shadow_lock(&partner)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn recompute_open_mergeability_updates_non_default_target_branch() {
        let mut dir = std::env::temp_dir();
        let ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        dir.push(format!("graft-cp-w1-relmerge-{}-{ns}", std::process::id()));
        let store = Arc::new(Store::open(&dir).unwrap());
        let cp = ControlPlane::new(
            store,
            Arc::new(DummyDp { clean_merge: true }),
            "",
            "all-in-one",
        );
        let cfg = cp
            .store
            .create_repo(RepoConfig::new("o", "relmerge", None))
            .unwrap();
        let head = "a".repeat(40);
        let mut change = zero_change();
        change.change_id = "rel-1".into();
        change.title = "release fix".into();
        change.target_branch = "release/v1".into();
        change.head_oid = head.clone();
        change.state = ChangeStateKind::Open;
        let saved = cp
            .store
            .upsert_change(&cfg.owner, &cfg.name, change)
            .unwrap();
        assert_eq!(saved.mergeability.kind, MergeabilityKind::Unchecked);

        let new_tip = "b".repeat(40);
        cp.recompute_open_mergeability(&cfg, "release/v1", &new_tip);
        let refreshed = cp
            .store
            .get_change(&cfg.owner, &cfg.name, saved.number)
            .unwrap();
        assert_eq!(refreshed.base_oid, new_tip);
        assert_eq!(refreshed.mergeability.kind, MergeabilityKind::Clean);
        assert_eq!(refreshed.mergeability.base_oid, new_tip);
        assert_eq!(refreshed.mergeability.head_oid, head);
        assert_eq!(refreshed.mergeability.result_tree_oid, "f".repeat(40));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prune_repo_locks_evicts_all_repo_caches_on_delete() {
        let (dir, cp) = temp_cp("cache-prune");
        let cfg = cp
            .store
            .create_repo(RepoConfig::new("o", "gone", None))
            .unwrap();
        let key = cfg.full_name();
        let _ = ControlPlane::per_repo_lock(&cp.radar_locks, &key);
        let _ = ControlPlane::per_repo_lock(&cp.train_locks, &key);
        let _ = cp.load_trusted_policy(&cfg, &"c".repeat(40), &["GIT_X=1".to_string()]);
        cp.radar_cache.write().unwrap().insert(
            key.clone(),
            (
                RadarCacheKey {
                    base_oid: String::new(),
                    policy_hash: String::new(),
                    changes: Vec::new(),
                },
                Arc::new(RadarReport {
                    repo: key.clone(),
                    base_branch: cfg.default_branch.clone(),
                    base_oid: String::new(),
                    active_changes: 0,
                    pair_overlaps: Vec::new(),
                    hotspot_contention: Vec::new(),
                    dangling_deletions: Vec::new(),
                    budget_alerts: Vec::new(),
                    generated_at: timex::now(),
                }),
            ),
        );
        cp.train_cache.write().unwrap().insert(
            key.clone(),
            (
                TrainCacheKey {
                    base_oid: String::new(),
                    policy_hash: String::new(),
                    changes: Vec::new(),
                },
                Arc::new(TrainReport {
                    repo: key.clone(),
                    base_branch: cfg.default_branch.clone(),
                    base_oid: String::new(),
                    final_tree_oid: String::new(),
                    clean_count: 0,
                    blocked_count: 0,
                    cumulative_hotspots: BTreeMap::new(),
                    entries: Vec::new(),
                    generated_at: timex::now(),
                }),
            ),
        );
        cp.pr_cache.lock().unwrap().insert(
            key.clone(),
            CachedGithubPrs {
                etag: "etag".into(),
                limit: 25,
                prs: Vec::new(),
            },
        );
        assert_eq!(cp.policy_cache.lock().unwrap().len(), 1);

        cp.delete_repo("o", "gone").unwrap();
        assert!(cp.radar_locks.lock().unwrap().is_empty());
        assert!(cp.train_locks.lock().unwrap().is_empty());
        assert!(cp.radar_cache.read().unwrap().is_empty());
        assert!(cp.train_cache.read().unwrap().is_empty());
        assert!(cp.pr_cache.lock().unwrap().is_empty());
        assert!(cp.policy_cache.lock().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_repo_lock_maps_skip_phantom_repos_and_prune_on_delete() {
        let (dir, cp) = temp_cp("lock-prune");
        // Nonexistent/invalid coordinates must never grow the lock maps.
        for i in 0..500 {
            let _ = cp.repo_mutation_lock("ghost", &format!("missing-{i}"));
            let _ = cp.repo_shadow_lock(&format!("ghost/missing-{i}"));
            let _ = cp.repo_epoch_lock(&format!("ghost/missing-{i}"));
            let _ = cp.repo_mutation_lock("bad..owner", "x");
        }
        assert!(cp.mutation_locks.lock().unwrap().is_empty());
        assert!(cp.shadow_locks.lock().unwrap().is_empty());
        assert!(cp.epoch_locks.lock().unwrap().is_empty());

        // Existing repos may cache exact locks; admin delete reclaims them.
        cp.create_repo(RepoConfig::new("o", "live", None)).unwrap();
        let m = cp.repo_mutation_lock("o", "live");
        let s = cp.repo_shadow_lock("o/live");
        let e = cp.repo_epoch_lock("o/live");
        assert_eq!(cp.mutation_locks.lock().unwrap().len(), 1);
        assert_eq!(cp.shadow_locks.lock().unwrap().len(), 1);
        assert_eq!(cp.epoch_locks.lock().unwrap().len(), 1);
        cp.delete_repo("o", "live").unwrap();
        assert!(cp.mutation_locks.lock().unwrap().is_empty());
        assert!(cp.shadow_locks.lock().unwrap().is_empty());
        assert!(cp.epoch_locks.lock().unwrap().is_empty());
        // A second lookup for the deleted repo must not re-insert entries.
        let _ = cp.repo_mutation_lock("o", "live");
        let _ = cp.repo_shadow_lock("o/live");
        assert!(cp.mutation_locks.lock().unwrap().is_empty());
        assert!(cp.shadow_locks.lock().unwrap().is_empty());
        drop((m, s, e));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reserved_change_ids_are_rejected_from_hook_push_options() {
        assert!(is_reserved_change_id("gh-pr-1"));
        assert!(is_reserved_change_id("peer-diverged-abc"));
        assert!(is_reserved_change_id("spawn-task-1"));
        assert!(is_reserved_change_id("chg-9"));
        assert!(!is_reserved_change_id("Igerrit123"));
        assert!(!is_reserved_change_id("owned-1"));

        // GitHub sync renumbers colliding upserts under the mutation lock
        // instead of silently overwriting a local change with another id.
        let mut local = zero_change();
        local.number = 7;
        local.change_id = "chg-7".into();
        let mut pr = zero_change();
        pr.number = 7;
        pr.change_id = "gh-pr-7".into();
        reconcile_github_sync_numbers(&[local.clone()], std::slice::from_mut(&mut pr));
        assert_eq!(pr.number, 8);
        let mut same = zero_change();
        same.number = 99;
        same.change_id = "chg-7".into();
        reconcile_github_sync_numbers(&[local], std::slice::from_mut(&mut same));
        assert_eq!(same.number, 7);

        let (dir, cp) = temp_cp("reserved-change-id");
        cp.create_repo(RepoConfig::new("o", "r", None)).unwrap();
        let principal = Principal {
            kind: PrincipalKind::Human,
            login: "alice".into(),
            role: Some(Role::Write),
            ..zero_principal()
        };
        for (kind, ref_name) in [
            ("pre-receive", "refs/heads/feature"),
            ("proc-receive", "refs/for/main"),
        ] {
            let req = HookRequest {
                kind: kind.into(),
                repo: "o/r".into(),
                actor: "alice".into(),
                updates: vec![graft_core::wire::HookRefUpdate {
                    old_oid: ZERO_OID.into(),
                    new_oid: "1".repeat(40),
                    ref_name: ref_name.into(),
                }],
                push_options: vec!["change-id=gh-pr-1".into()],
                git_env: Vec::new(),
                principal: Some(principal.clone()),
            };
            let resp = cp.handle_hook(req).unwrap();
            let rejected = !resp.allowed
                || resp
                    .results
                    .iter()
                    .any(|r| !r.ok && r.reason.contains("reserved"));
            assert!(rejected, "{kind} must reject reserved change-id: {resp:?}");
        }
        let post = HookRequest {
            kind: "post-receive".into(),
            repo: "o/r".into(),
            actor: "alice".into(),
            updates: vec![graft_core::wire::HookRefUpdate {
                old_oid: ZERO_OID.into(),
                new_oid: "2".repeat(40),
                ref_name: "refs/heads/feature".into(),
            }],
            push_options: vec!["change-id=chg-7".into()],
            git_env: Vec::new(),
            principal: Some(principal),
        };
        let resp = cp.handle_hook(post).unwrap();
        assert!(
            resp.messages
                .iter()
                .any(|m| m.contains("reserved change-id")),
            "post-receive must reject reserved change-id: {resp:?}"
        );
        assert!(
            cp.store.list_changes("o", "r", None).unwrap().is_empty(),
            "rejected reserved change-id must not create changes"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn maintainer_hook_push_allows_spawn_prefix_only() {
        assert!(is_reserved_change_id_for_hook("spawn-77", Role::Write));
        assert!(!is_reserved_change_id_for_hook(
            "spawn-77",
            Role::Maintainer
        ));
        assert!(!is_reserved_change_id_for_hook("spawn-77", Role::Admin));
        assert!(is_reserved_change_id_for_hook("gh-pr-1", Role::Admin));
        assert!(is_reserved_change_id_for_hook(
            "peer-diverged-1",
            Role::Admin
        ));
        assert!(is_reserved_change_id_for_hook("chg-1", Role::Admin));

        let (dir, cp) = temp_cp("maintainer-spawn-change-id");
        cp.create_repo(RepoConfig::new("o", "r", None)).unwrap();
        let make_req = |kind: &str, ref_name: &str, cid: &str, role: Role| HookRequest {
            kind: kind.into(),
            repo: "o/r".into(),
            actor: "ctrl".into(),
            updates: vec![graft_core::wire::HookRefUpdate {
                old_oid: ZERO_OID.into(),
                new_oid: "1".repeat(40),
                ref_name: ref_name.into(),
            }],
            push_options: vec![format!("change-id={cid}")],
            git_env: Vec::new(),
            principal: Some(Principal {
                kind: PrincipalKind::Human,
                login: "ctrl".into(),
                role: Some(role),
                ..zero_principal()
            }),
        };
        let is_reserved_reject = |resp: &HookResponse| {
            resp.messages.iter().any(|m| m.contains("reserved"))
                || resp
                    .results
                    .iter()
                    .any(|r| !r.ok && r.reason.contains("reserved"))
        };
        for (kind, ref_name, cid, role) in [
            ("pre-receive", "refs/heads/feature", "spawn-77", Role::Write),
            ("proc-receive", "refs/for/main", "spawn-77", Role::Write),
            ("pre-receive", "refs/heads/feature", "gh-pr-1", Role::Admin),
            ("proc-receive", "refs/for/main", "gh-pr-1", Role::Admin),
        ] {
            let resp = cp.handle_hook(make_req(kind, ref_name, cid, role)).unwrap();
            assert!(
                is_reserved_reject(&resp),
                "{kind} {role:?} {cid} must be rejected: {resp:?}"
            );
        }
        let allowed = cp
            .handle_hook(make_req(
                "pre-receive",
                "refs/heads/feature",
                "spawn-77",
                Role::Admin,
            ))
            .unwrap();
        assert!(
            !allowed.messages.iter().any(|m| m.contains("reserved")),
            "Admin pre-receive must allow spawn-* change-id: {allowed:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_shadow_diffs_preserve_order_and_handle_errors() {
        struct ScriptedDiffDp;
        impl DataPlaneClient for ScriptedDiffDp {
            fn ensure_repo(&self, _req: EnsureRepoRequest) -> Result<(), RpcError> {
                Ok(())
            }
            fn resolve_ref(
                &self,
                _req: ResolveRefRequest,
            ) -> Result<graft_core::wire::ResolveRefResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn list_refs(&self, _req: RepoKey) -> Result<Vec<Ref>, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn read_blob(
                &self,
                _req: ReadBlobRequest,
            ) -> Result<graft_core::wire::ReadBlobResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn read_blob_preview(
                &self,
                _req: graft_core::wire::ReadBlobPreviewRequest,
            ) -> Result<graft_core::wire::ReadBlobPreviewResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn read_git_blob(
                &self,
                _req: graft_core::wire::ReadGitBlobRequest,
            ) -> Result<graft_core::wire::ReadGitBlobResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn list_tree(
                &self,
                _req: graft_core::wire::ListTreeRequest,
            ) -> Result<graft_core::wire::ListTreeResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn list_commits(
                &self,
                _req: graft_core::wire::ListCommitsRequest,
            ) -> Result<graft_core::wire::ListCommitsResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn patch_diff(
                &self,
                _req: graft_core::wire::PatchDiffRequest,
            ) -> Result<graft_core::wire::PatchDiffResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn diff(&self, req: DiffRequest) -> Result<DiffResponse, RpcError> {
                if req.head == "err" {
                    return Err(RpcError::Internal("boom".into()));
                }
                if req.head == "nomerge" {
                    return Ok(DiffResponse {
                        merge_base: String::new(),
                        has_merge_base: false,
                        added: Vec::new(),
                        modified: Vec::new(),
                        deleted: Vec::new(),
                        all: Vec::new(),
                    });
                }
                Ok(DiffResponse {
                    merge_base: "base".into(),
                    has_merge_base: true,
                    added: vec![format!("file-{}.rs", req.head)],
                    modified: Vec::new(),
                    deleted: Vec::new(),
                    all: vec![format!("file-{}.rs", req.head)],
                })
            }
            fn commit_info(
                &self,
                _req: CommitInfoRequest,
            ) -> Result<graft_core::wire::CommitMeta, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn batch_merge_tree(
                &self,
                _req: BatchMergeTreeRequest,
            ) -> Result<graft_core::wire::BatchMergeTreeResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn scan_quarantine(
                &self,
                _req: ScanRequest,
            ) -> Result<graft_core::wire::ScanResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn update_ref(&self, _req: UpdateRefRequest) -> Result<(), RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn land(&self, _req: LandRequest) -> Result<graft_core::wire::LandResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn commit_tree(
                &self,
                _req: CommitTreeRequest,
            ) -> Result<graft_core::wire::CommitTreeResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn shadow_fetch(
                &self,
                _req: ShadowFetchRequest,
            ) -> Result<graft_core::wire::ShadowFetchResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn push_upstream(
                &self,
                _req: UpstreamPushRequest,
            ) -> Result<graft_core::wire::UpstreamPushResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn probe_peer_ref(
                &self,
                _req: PeerProbeRequest,
            ) -> Result<graft_core::wire::PeerProbeResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn sync_peer(
                &self,
                _req: graft_core::wire::PeerSyncRequest,
            ) -> Result<graft_core::wire::PeerSyncResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn maintain(
                &self,
                _req: MaintainRequest,
            ) -> Result<graft_core::wire::MaintainResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn put_artifact(
                &self,
                _owner: &str,
                _name: &str,
                _filename: &str,
                _content_type: &str,
                _change_num: i64,
                _data: &[u8],
            ) -> Result<graft_core::model::ArtifactMeta, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn get_artifact(
                &self,
                _owner: &str,
                _name: &str,
                _digest: &str,
            ) -> Result<(Vec<u8>, graft_core::model::ArtifactMeta), RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn write_cob(
                &self,
                _req: graft_core::wire::COBWriteRequest,
            ) -> Result<graft_core::wire::COBWriteResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn list_cobs(
                &self,
                _req: graft_core::wire::COBListRequest,
            ) -> Result<graft_core::wire::COBListResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn ingest_bundle(
                &self,
                _req: graft_core::wire::SpawnBundleIngestDPRequest,
            ) -> Result<graft_core::wire::SpawnBundleIngestDPResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
            fn apply_failover(
                &self,
                _req: graft_core::wire::FailoverRequest,
            ) -> Result<graft_core::wire::FailoverResponse, RpcError> {
                Err(RpcError::Internal("unused".into()))
            }
        }

        let (dir, mut cp) = temp_cp("pardiff");
        cp.dp = Arc::new(ScriptedDiffDp);
        let jobs = vec![
            (0, "base".into(), "h0".into()),
            (1, "base".into(), "err".into()),
            (2, "base".into(), "h2".into()),
            (3, "base".into(), "nomerge".into()),
            (4, "base".into(), "h4".into()),
            (5, "base".into(), "h5".into()),
            (6, "base".into(), "h6".into()),
        ];
        let results = cp.run_shadow_diffs("o", "r", &jobs);
        assert_eq!(results.len(), jobs.len());
        assert_eq!(results[0].as_ref().unwrap().all, vec!["file-h0.rs"]);
        assert!(results[1].is_none());
        assert_eq!(results[2].as_ref().unwrap().all, vec!["file-h2.rs"]);
        assert!(!results[3].as_ref().unwrap().has_merge_base);
        assert_eq!(results[4].as_ref().unwrap().all, vec!["file-h4.rs"]);
        assert_eq!(results[5].as_ref().unwrap().all, vec!["file-h5.rs"]);
        assert_eq!(results[6].as_ref().unwrap().all, vec!["file-h6.rs"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parallel_reconcile_disappeared_prs_preserves_order_and_outcomes() {
        if !crate::github::test_require_local_upstream_opt_in() {
            return;
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mock_addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let mut workers = Vec::new();
            for _ in 0..4 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                workers.push(std::thread::spawn(move || {
                    let mut buf = [0u8; 2048];
                    let n = s.read(&mut buf).unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (status, body) = if req.contains("/pulls/104 ") {
                        (
                            "200 OK",
                            r#"{"number":104,"title":"m","state":"closed","merged_at":"2026-12-29T00:00:00Z","merge_commit_sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","head":{"sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","ref":"feat-104"},"base":{"ref":"main"},"user":{"login":"alice"},"html_url":"https://example/104","updated_at":"2026-12-29T00:00:00Z"}"#,
                        )
                    } else if req.contains("/pulls/103 ") {
                        (
                            "200 OK",
                            r#"{"number":103,"title":"c","state":"closed","merged_at":null,"head":{"sha":"cccccccccccccccccccccccccccccccccccccccc","ref":"feat-103"},"base":{"ref":"main"},"user":{"login":"alice"},"html_url":"https://example/103","updated_at":"2026-12-29T00:00:00Z"}"#,
                        )
                    } else if req.contains("/pulls/102 ") {
                        (
                            "200 OK",
                            r#"{"number":102,"title":"o","state":"open","merged_at":null,"head":{"sha":"dddddddddddddddddddddddddddddddddddddddd","ref":"feat-102"},"base":{"ref":"main"},"user":{"login":"alice"},"html_url":"https://example/102","updated_at":"2026-12-29T00:00:00Z"}"#,
                        )
                    } else {
                        ("404 Not Found", r#"{"message":"Not Found"}"#)
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes());
                }));
            }
            for w in workers {
                let _ = w.join();
            }
        });

        let (dir, mut cp) = temp_cp("parreconcile");
        cp.github_api_base = format!("http://{mock_addr}");
        let mut existing = HashMap::new();
        for num in [101i64, 102, 103, 104] {
            existing.insert(
                num,
                Change {
                    number: num,
                    change_id: format!("gh-pr-{num}"),
                    state: ChangeStateKind::Open,
                    ..zero_change()
                },
            );
        }
        let open_nums = HashSet::new();
        let mut upserts = Vec::new();
        let out = cp.reconcile_disappeared_prs(
            "o",
            "r",
            &cp.github_api_base,
            &existing,
            &open_nums,
            &mut upserts,
        );
        srv.join().unwrap();

        let nums: Vec<i64> = upserts.iter().map(|c| c.number).collect();
        assert_eq!(nums, vec![104, 103]);
        assert_eq!(upserts[0].state, ChangeStateKind::Merged);
        assert_eq!(upserts[0].merged_commit_oid, "a".repeat(40));
        assert_eq!(upserts[1].state, ChangeStateKind::Closed);
        assert_eq!(out.evicted_open_prs, HashSet::from([102]));
        assert_eq!(out.not_found_prs, HashSet::from([101]));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
